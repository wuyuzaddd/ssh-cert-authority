package loadtest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	contract "sshca.local/contract"

	"github.com/cloudtools/ssh-cert-authority/internal/approvalassert"
	"github.com/cloudtools/ssh-cert-authority/internal/devicetoken"
	"github.com/cloudtools/ssh-cert-authority/internal/store/postgres"
)

type deviceRuntime struct {
	identity      *DeviceIdentity
	token         string
	approverToken string
	client        *http.Client
}

type trustRuntimeState struct {
	mu         sync.RWMutex
	bundleETag string
	krlETag    string
	initial    TrustInitial

	metricMu sync.Mutex
	metrics  ETagMetrics
	change   *ETagChangeResult
}

func (t *trustRuntimeState) snapshot() (ETagMetrics, *ETagChangeResult) {
	t.metricMu.Lock()
	defer t.metricMu.Unlock()
	m := t.metrics
	m.Violations = append([]string(nil), t.metrics.Violations...)
	var change *ETagChangeResult
	if t.change != nil {
		c := *t.change
		change = &c
	}
	return m, change
}

func (t *trustRuntimeState) addViolation(format string, args ...any) {
	t.metricMu.Lock()
	defer t.metricMu.Unlock()
	if len(t.metrics.Violations) < 50 {
		t.metrics.Violations = append(t.metrics.Violations, fmt.Sprintf(format, args...))
	}
}

type roundEngine struct {
	spec            BenchmarkProfile
	ds              *Dataset
	layout          WorkloadLayout
	store           *postgres.Store
	cfg             *RunConfig
	nonce           []byte
	decisionCount   int
	pollCount       int
	collector       *Collector
	ledger          *auditLedger
	approverRuntime []*deviceRuntime
	createRuntime   []*deviceRuntime
	pollRuntime     map[int]*deviceRuntime
	auditRuntime    []*deviceRuntime
	auditBuilders   []*AuditBatchBuilder
	trustRuntime    []*deviceRuntime
	trustState      *trustRuntimeState
	targets         []DeviceDescriptor
	seq             map[Endpoint]*atomic.Uint64
	auditBatchSeq   atomic.Uint64
	clients         []*http.Client
	manager         *devicetoken.Manager
	stageDir        string
	windowEnd       time.Time
	sampler         *ResourceSampler
	// Test seams: production leaves these nil and uses executeRequest /
	// startControlledETagChange. They let engine tests drive slow-drain and
	// controlled-change failure paths without internal service calls.
	executeFn          func(context.Context, Endpoint, Phase) Observation
	controlledChangeFn func(context.Context, time.Time) <-chan struct{}
}

func newRoundEngine(ctx context.Context, cfg *RunConfig, spec BenchmarkProfile, ds *Dataset, layout WorkloadLayout,
	store *postgres.Store, nonce []byte, decisionCount, pollCount int) (*roundEngine, error) {
	manager, err := devicetoken.NewManager(cfg.TokenSecret, devicetoken.TTLs{
		Device: 6 * time.Hour, Admin: 15 * time.Minute, Approver: 6 * time.Hour,
	})
	if err != nil {
		return nil, err
	}
	e := &roundEngine{
		spec: spec, ds: ds, layout: layout, store: store, cfg: cfg, nonce: nonce,
		decisionCount: decisionCount, pollCount: pollCount,
		collector: NewCollector(spec), ledger: newAuditLedger(),
		pollRuntime: make(map[int]*deviceRuntime),
		trustState:  &trustRuntimeState{},
		seq:         make(map[Endpoint]*atomic.Uint64),
		manager:     manager,
	}
	for _, endpoint := range Endpoints {
		e.seq[endpoint] = &atomic.Uint64{}
	}
	{
		count := spec.Targets
		if count < 1 {
			count = 1
		}
		e.targets = make([]DeviceDescriptor, count)
		start := ds.TargetDeviceIndex(0)
		for i := 0; i < count; i++ {
			e.targets[i] = ds.Device(start + i)
		}
	}

	makeRuntime := func(index int, approver bool) (*deviceRuntime, error) {
		identity, err := ds.DeviceIdentity(index)
		if err != nil {
			return nil, err
		}
		client, err := NewTLSClient(identity, cfg.ServerCAPEM, spec.Thresholds.MaxRequestTimeout)
		if err != nil {
			return nil, err
		}
		e.clients = append(e.clients, client)
		token, _, err := identity.DeviceToken(manager)
		if err != nil {
			return nil, err
		}
		rt := &deviceRuntime{identity: identity, token: token, client: client}
		if approver {
			approverToken, _, err := identity.ApproverToken(manager)
			if err != nil {
				return nil, err
			}
			rt.approverToken = approverToken
		}
		return rt, nil
	}
	for i := 0; i < layout.ApproverCount; i++ {
		rt, err := makeRuntime(i, true)
		if err != nil {
			return nil, err
		}
		e.approverRuntime = append(e.approverRuntime, rt)
	}
	for _, idx := range layout.CreateDevices {
		rt, err := makeRuntime(idx, false)
		if err != nil {
			return nil, err
		}
		e.createRuntime = append(e.createRuntime, rt)
	}
	for _, idx := range layout.PollDevices {
		rt, err := makeRuntime(idx, false)
		if err != nil {
			return nil, err
		}
		e.pollRuntime[idx] = rt
	}
	for i, idx := range layout.AuditDevices {
		rt, err := makeRuntime(idx, false)
		if err != nil {
			return nil, err
		}
		e.auditRuntime = append(e.auditRuntime, rt)
		deviceNonce := append([]byte(fmt.Sprintf("audit-device:%d:", i)), nonce...)
		builder, err := NewAuditBatchBuilder(ds, idx, deviceNonce)
		if err != nil {
			return nil, err
		}
		e.auditBuilders = append(e.auditBuilders, builder)
	}
	for _, idx := range layout.TrustDevices {
		rt, err := makeRuntime(idx, false)
		if err != nil {
			return nil, err
		}
		e.trustRuntime = append(e.trustRuntime, rt)
	}
	if len(e.createRuntime) == 0 || len(e.auditRuntime) == 0 || len(e.trustRuntime) == 0 || len(e.pollRuntime) == 0 {
		return nil, fmt.Errorf("workload role pools are incomplete")
	}
	initial, err := FetchTrustInitial(ctx, e.trustRuntime[0].client, e.trustRuntime[0].token, cfg.CAURL)
	if err != nil {
		return nil, err
	}
	e.trustState.initial = *initial
	e.trustState.bundleETag = initial.BundleETag
	e.trustState.krlETag = initial.KRLEtag
	return e, nil
}

func (e *roundEngine) closeClients() {
	for _, client := range e.clients {
		CloseIdle(client)
	}
}

func (e *roundEngine) nextSeq(endpoint Endpoint) uint64 {
	return e.seq[endpoint].Add(1) - 1
}

func (e *roundEngine) execute(ctx context.Context, endpoint Endpoint, phase Phase) Observation {
	var obs Observation
	if e.executeFn != nil {
		obs = e.executeFn(ctx, endpoint, phase)
	} else {
		switch endpoint {
		case EndpointCreate:
			obs = e.createRequest(ctx, phase)
		case EndpointStatus:
			obs = e.statusRequest(ctx, phase)
		case EndpointPending:
			obs = e.pendingRequest(ctx, phase)
		case EndpointDecision:
			obs = e.decisionRequest(ctx, phase)
		case EndpointBundle:
			obs = e.trustRequest(ctx, phase, EndpointBundle)
		case EndpointKRL:
			obs = e.trustRequest(ctx, phase, EndpointKRL)
		case EndpointAudit:
			obs = e.auditRequest(ctx, phase)
		default:
			obs = Observation{Endpoint: endpoint, Phase: phase, Error: "unknown endpoint"}
		}
	}
	if obs.CompletedAt.IsZero() {
		obs.CompletedAt = time.Now().UTC()
	}
	if !obs.Legal && obs.Error != "" && obs.ErrorClass == "" {
		obs.ErrorClass = inferObservationErrorClass(obs)
	}
	return obs
}

func doHTTP(ctx context.Context, client *http.Client, method, rawURL, token, idempotencyKey string, headers map[string]string, body []byte) (int, []byte, http.Header, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return 0, nil, nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", idempotencyKey)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	payload, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, payload, resp.Header, nil
}

func (e *roundEngine) createRequest(ctx context.Context, phase Phase) Observation {
	start := time.Now()
	seq := e.nextSeq(EndpointCreate)
	idx := int(seq) % len(e.createRuntime)
	rt := e.createRuntime[idx]
	subjectIdx := e.layout.CreateSubjects[idx]
	pairedApprover := e.ds.Device(subjectIdx)
	targetIdx := e.ds.TargetDeviceIndex(seq)
	target := e.targets[int(seq)%len(e.targets)]
	publicKey := uniqueEd25519SSHAuthorized("create", int(seq))
	var err error
	approverUUID := contract.UUID(pairedApprover.UUID)
	audit := contract.AuditContext{
		ConnectionMode:     "DIRECT",
		SubjectUUID:        contract.UUID(rt.identity.SubjectUUID),
		SubjectAccount:     rt.identity.SubjectAccount,
		SubjectType:        "HUMAN",
		ApproverDeviceUUID: &approverUUID,
		InitiatorUUID:      contract.UUID(rt.identity.UUID),
		InitiatorHostname:  rt.identity.Hostname,
		InitiatorIP:        loadIP(60, int(seq)),
		InitiatorPlatform:  "LINUX",
		InitiatorAccount:   rt.identity.SubjectAccount,
		TargetUUID:         contract.UUID(target.UUID),
		TargetHostname:     target.Hostname,
		TargetIP:           loadIP(31, int(seq)),
		AppContext:         "ssh",
		AppContextSource:   "DECLARED",
	}
	if seq%5 == 4 {
		hopIdx := e.ds.HeadlessDeviceIndex(subjectIdx, 1)
		if hopIdx == targetIdx {
			hopIdx = e.ds.HeadlessDeviceIndex(subjectIdx, 2)
		}
		hop := e.ds.Device(hopIdx)
		hopUUID := contract.UUID(hop.UUID)
		audit.ConnectionMode = "VIA_TRANSPORT_HOP"
		audit.TransportHopUUID = &hopUUID
		audit.TransportHopHostname = hop.Hostname
		audit.TransportHopIP = loadIP(50, int(seq))
		audit.TransportHopSessionID = fmt.Sprintf("load-create-%08d", seq)
	}
	body, err := json.Marshal(contract.CertificateRequest{
		PublicKey:          publicKey,
		CertificatePurpose: "STANDARD",
		TTLSeconds:         300,
		Principals:         []string{"alice"},
		Audit:              audit,
	})
	if err != nil {
		return Observation{Endpoint: EndpointCreate, Phase: phase, Duration: time.Since(start), Error: err.Error()}
	}
	idem := "load-create-" + scopedUUID(e.nonce, "create-idem", seq, 0)
	status, respBody, _, reqErr := doHTTP(ctx, rt.client, http.MethodPost, e.cfg.CAURL+"/v1/certificates", rt.token, idem, nil, body)
	duration := time.Since(start)
	obs := Observation{Endpoint: EndpointCreate, Phase: phase, Status: status, Duration: duration}
	if reqErr != nil {
		obs.Error = reqErr.Error()
		return obs
	}
	obs.Unexpected5xx = status >= 500 && status <= 599
	if status < 200 || status > 202 {
		obs.Error = fmt.Sprintf("unexpected status %d: %s", status, truncateBody(respBody))
		return obs
	}
	var receipt contract.RequestReceipt
	if err := json.Unmarshal(respBody, &receipt); err != nil || string(receipt.RequestID) == "" {
		obs.Error = fmt.Sprintf("invalid create receipt status=%d body=%s", status, truncateBody(respBody))
		return obs
	}
	obs.Legal = true
	if phase == PhaseMeasure {
		obs.RequestID = string(receipt.RequestID)
	}
	return obs
}

func (e *roundEngine) statusRequest(ctx context.Context, phase Phase) Observation {
	start := time.Now()
	seq := e.nextSeq(EndpointStatus)
	if e.pollCount == 0 {
		return Observation{Endpoint: EndpointStatus, Phase: phase, Duration: time.Since(start), Error: "no poll requests seeded"}
	}
	resource := seq / 2
	j := int(resource % uint64(e.pollCount))
	requestID := scopedUUID(e.nonce, "poll-request", uint64(j), 0)
	ownerIdx := e.layout.PollDevices[j%len(e.layout.PollDevices)]
	rt := e.pollRuntime[ownerIdx]
	conditional := seq%2 == 1
	headers := map[string]string{}
	if conditional {
		headers["If-None-Match"] = `"0"`
	}
	status, body, respHeaders, err := doHTTP(ctx, rt.client, http.MethodGet, e.cfg.CAURL+"/v1/certificates/"+requestID, rt.token, "", headers, nil)
	duration := time.Since(start)
	obs := Observation{Endpoint: EndpointStatus, Phase: phase, Status: status, Duration: duration}
	if err != nil {
		obs.Error = err.Error()
		if phase == PhaseMeasure {
			if conditional {
				e.recordExpected304(false, "status conditional transport error")
			} else {
				e.recordExpected200(false)
				e.trustState.addViolation("status unconditional transport error: %v", err)
			}
		}
		return obs
	}
	obs.Unexpected5xx = status >= 500 && status <= 599
	etag := respHeaders.Get("ETag")
	if conditional {
		obs.Expected304 = true
		if status == http.StatusNotModified && len(body) == 0 && etag == `"0"` {
			obs.Legal = true
			obs.Got304 = true
			if phase == PhaseMeasure {
				e.recordExpected304(true, "")
			}
		} else {
			obs.Error = fmt.Sprintf("status conditional expected 304 empty etag \"0\", got status=%d body=%d etag=%q", status, len(body), etag)
			if phase == PhaseMeasure {
				e.recordExpected304(false, obs.Error)
			}
		}
		return obs
	}
	var parsed contract.CertificateStatusResponse
	validBody := status == http.StatusOK && etag == `"0"` && json.Unmarshal(body, &parsed) == nil &&
		string(parsed.RequestID) == requestID && parsed.Status == "PENDING"
	if validBody {
		obs.Legal = true
		if phase == PhaseMeasure {
			e.recordExpected200(true)
		}
	} else {
		obs.Error = fmt.Sprintf("status unconditional expected 200 pending etag \"0\", got status=%d etag=%q body=%s", status, etag, truncateBody(body))
		if phase == PhaseMeasure {
			e.recordExpected200(false)
			e.trustState.addViolation("%s", obs.Error)
		}
	}
	return obs
}

func (e *roundEngine) pendingRequest(ctx context.Context, phase Phase) Observation {
	start := time.Now()
	seq := e.nextSeq(EndpointPending)
	idx := int(seq) % len(e.approverRuntime)
	rt := e.approverRuntime[idx]
	// The frozen contract defines GET /v1/approvals/pending as a 200 snapshot
	// response with no ETag/If-None-Match semantics (docs/performance-baseline
	// erratum); assert the documented 200 response only.
	status, body, _, err := doHTTP(ctx, rt.client, http.MethodGet, e.cfg.CAURL+"/v1/approvals/pending?limit=20", rt.approverToken, "", nil, nil)
	duration := time.Since(start)
	obs := Observation{Endpoint: EndpointPending, Phase: phase, Status: status, Duration: duration}
	if err != nil {
		obs.Error = err.Error()
		return obs
	}
	obs.Unexpected5xx = status >= 500 && status <= 599
	var list struct {
		Items      []json.RawMessage `json:"items"`
		ServerTime string            `json:"server_time"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &list) != nil || list.ServerTime == "" {
		obs.Error = fmt.Sprintf("pending snapshot expected 200 list with server_time, got status=%d body=%s", status, truncateBody(body))
		return obs
	}
	obs.Legal = true
	return obs
}

func (e *roundEngine) decisionRequest(ctx context.Context, phase Phase) Observation {
	start := time.Now()
	seq := e.nextSeq(EndpointDecision)
	k := int(seq)
	if k >= e.decisionCount {
		return Observation{Endpoint: EndpointDecision, Phase: phase, Duration: time.Since(start), Error: fmt.Sprintf("decision pool exhausted at %d (seeded %d)", k, e.decisionCount)}
	}
	requestID := scopedUUID(e.nonce, "pending-request", uint64(k), 0)
	approverIdx := k % len(e.approverRuntime)
	rt := e.approverRuntime[approverIdx]
	payload := approvalassert.CanonicalPayload(requestID, 0, "APPROVE")
	signature := base64.StdEncoding.EncodeToString(ed25519.Sign(rt.identity.PrivateKey, payload))
	body, err := json.Marshal(contract.ApprovalDecisionRequest{
		Decision:         contract.ApprovalDecision("APPROVE"),
		ExpectedRevision: 0,
		Approver: contract.ApproverIdentity{
			Account:         rt.identity.SubjectAccount,
			DeviceUUID:      contract.UUID(rt.identity.UUID),
			Hostname:        rt.identity.Hostname,
			IP:              loadIP(40, k),
			AuthMethod:      contract.AuthMethod("FIDO2"),
			AuthenticatedAt: time.Now().UTC(),
			Assertion:       signature,
		},
	})
	if err != nil {
		return Observation{Endpoint: EndpointDecision, Phase: phase, Duration: time.Since(start), Error: err.Error()}
	}
	idem := "load-decision-" + requestID
	status, respBody, _, reqErr := doHTTP(ctx, rt.client, http.MethodPost,
		e.cfg.CAURL+"/v1/approvals/"+requestID+"/decision", rt.approverToken, idem, nil, body)
	duration := time.Since(start)
	obs := Observation{Endpoint: EndpointDecision, Phase: phase, Status: status, Duration: duration}
	if reqErr != nil {
		obs.Error = reqErr.Error()
		return obs
	}
	obs.Unexpected5xx = status >= 500 && status <= 599
	var decision contract.ApprovalDecisionResponse
	if status != http.StatusOK || json.Unmarshal(respBody, &decision) != nil ||
		string(decision.RequestID) != requestID || !decision.CertificateReady || decision.Status != "ISSUED" {
		obs.Error = fmt.Sprintf("decision expected 200 issued, got status=%d body=%s", status, truncateBody(respBody))
		return obs
	}
	obs.Legal = true
	return obs
}

func (e *roundEngine) trustRequest(ctx context.Context, phase Phase, endpoint Endpoint) Observation {
	start := time.Now()
	seq := e.nextSeq(endpoint)
	rt := e.trustRuntime[int(seq)%len(e.trustRuntime)]
	e.trustState.mu.RLock()
	defer e.trustState.mu.RUnlock()

	currentETag := e.trustState.bundleETag
	path := "/v1/ca/public-keys"
	if endpoint == EndpointKRL {
		currentETag = e.trustState.krlETag
		path = "/v1/revocations/krl"
	}
	conditional := seq%10 != 0
	headers := map[string]string{}
	if conditional {
		headers["If-None-Match"] = currentETag
	} else if (seq/10)%2 == 1 {
		headers["If-None-Match"] = `"stale-loadtest-etag"`
	}
	status, body, respHeaders, err := doHTTP(ctx, rt.client, http.MethodGet, e.cfg.CAURL+path, rt.token, "", headers, nil)
	duration := time.Since(start)
	obs := Observation{Endpoint: endpoint, Phase: phase, Status: status, Duration: duration}
	if err != nil {
		obs.Error = err.Error()
		if phase == PhaseMeasure {
			if conditional {
				e.recordExpected304(false, err.Error())
			} else {
				e.recordExpected200(false)
				e.trustState.addViolation("%s transport error: %v", endpoint, err)
			}
		}
		return obs
	}
	obs.Unexpected5xx = status >= 500 && status <= 599
	etag := respHeaders.Get("ETag")
	if conditional {
		obs.Expected304 = true
		if status == http.StatusNotModified && len(body) == 0 && etag == currentETag {
			obs.Legal = true
			obs.Got304 = true
			if phase == PhaseMeasure {
				e.recordExpected304(true, "")
				e.recordTrustSpecific(endpoint, true)
			}
		} else {
			obs.Error = fmt.Sprintf("%s conditional expected 304 empty etag=%q, got status=%d body=%d etag=%q", endpoint, currentETag, status, len(body), etag)
			if phase == PhaseMeasure {
				e.recordExpected304(false, obs.Error)
				e.recordTrustSpecific(endpoint, true)
			}
		}
		return obs
	}
	valid := status == http.StatusOK && etag == currentETag && len(body) > 0
	if valid {
		if endpoint == EndpointBundle {
			_, err = ValidateBundleJSON(body)
			valid = err == nil
		} else {
			valid = ValidateKRLBytes(body) == nil && respHeaders.Get("X-KRL-Version") != ""
		}
	}
	if valid {
		obs.Legal = true
		if phase == PhaseMeasure {
			e.recordExpected200(true)
			e.recordTrustSpecific(endpoint, false)
		}
	} else {
		obs.Error = fmt.Sprintf("%s expected 200 current etag=%q, got status=%d etag=%q body=%s", endpoint, currentETag, status, etag, truncateBody(body))
		if phase == PhaseMeasure {
			e.recordExpected200(false)
			e.recordTrustSpecific(endpoint, false)
			e.trustState.addViolation("%s", obs.Error)
		}
	}
	return obs
}

func (e *roundEngine) recordExpected304(ok bool, violation string) {
	e.trustState.metricMu.Lock()
	defer e.trustState.metricMu.Unlock()
	e.trustState.metrics.Expected304++
	e.trustState.metrics.ConditionalRequests++
	if ok {
		e.trustState.metrics.Got304++
	} else if violation != "" && len(e.trustState.metrics.Violations) < 50 {
		e.trustState.metrics.Violations = append(e.trustState.metrics.Violations, violation)
	}
}

func (e *roundEngine) recordExpected200(ok bool) {
	e.trustState.metricMu.Lock()
	defer e.trustState.metricMu.Unlock()
	e.trustState.metrics.Expected200++
	e.trustState.metrics.UnconditionalRequests++
	if ok {
		e.trustState.metrics.Got200++
	}
}

func (e *roundEngine) recordTrustSpecific(endpoint Endpoint, conditional bool) {
	e.trustState.metricMu.Lock()
	defer e.trustState.metricMu.Unlock()
	switch endpoint {
	case EndpointBundle:
		if conditional {
			e.trustState.metrics.BundleConditional++
		}
	case EndpointKRL:
		e.trustState.metrics.KRL++
	}
}

func (e *roundEngine) recordAudit(phase Phase, completedAt time.Time, auditObs AuditObservation) {
	if auditObs.ScheduledPhase == "" {
		auditObs.ScheduledPhase = phase
	}
	auditObs.Phase = ClassifyCompletion(phase, completedAt, e.windowEnd)
	e.collector.RecordAudit(auditObs)
}

func (e *roundEngine) recordObservation(obs Observation) {
	obs.Phase = ClassifyCompletion(obs.Phase, obs.CompletedAt, e.windowEnd)
	if !obs.Legal && obs.Error != "" && obs.ErrorClass == "" {
		obs.ErrorClass = inferObservationErrorClass(obs)
	}
	e.collector.Record(obs)
}

func (e *roundEngine) recordDispatchTimeout(endpoint Endpoint, phase Phase, scheduledAt, completed time.Time, detail string) {
	obs := Observation{
		Endpoint: endpoint, Phase: phase, Status: 0, Duration: 0,
		Error: "dispatch_timeout: " + detail, ErrorClass: ErrorClassDispatchTimeout,
		CompletedAt: completed,
	}
	// Never-sent: classify the failure in flow/error aggregation and audit
	// reconciliation, but do not add to the audit ledger or latency samples.
	e.recordObservation(obs)
	if endpoint == EndpointAudit {
		e.collector.RecordAuditNeverSent(phase, e.spec.AuditBatchSize)
	}
}

func (e *roundEngine) auditRequest(ctx context.Context, phase Phase) Observation {
	start := time.Now()
	seq := e.auditBatchSeq.Add(1) - 1
	idx := int(seq) % len(e.auditRuntime)
	rt := e.auditRuntime[idx]
	payload, err := e.auditBuilders[idx].Build(seq, e.spec.AuditBatchSize, time.Now().UTC())
	if err != nil {
		completed := time.Now().UTC()
		obs := Observation{Endpoint: EndpointAudit, Phase: phase, Duration: time.Since(start), Error: "build batch: " + err.Error(), ErrorClass: ErrorClassHarness, CompletedAt: completed}
		e.recordAudit(phase, completed, AuditObservation{ScheduledPhase: phase, Error: obs.Error, ErrorClass: ErrorClassHarness})
		return obs
	}
	// Add to the exact sent-event ledger before the HTTP attempt. Never-sent
	// dispatch-timeout batches never reach this point; sent-unaccepted batches
	// stay in the ledger so loss is detected for the measurement phase.
	if err := e.ledger.Add(payload, phase); err != nil {
		completed := time.Now().UTC()
		obs := Observation{Endpoint: EndpointAudit, Phase: phase, Duration: time.Since(start), Error: "ledger add: " + err.Error(), ErrorClass: ErrorClassHarness, CompletedAt: completed}
		e.recordAudit(phase, completed, AuditObservation{ScheduledPhase: phase, Error: obs.Error, ErrorClass: ErrorClassHarness})
		return obs
	}
	idem := "load-audit-" + payload.BatchID
	status, body, _, reqErr := doHTTP(ctx, rt.client, http.MethodPost, e.cfg.CAURL+"/v1/audit/events", rt.token, idem, nil, payload.Body)
	duration := time.Since(start)
	completed := time.Now().UTC()
	obs := Observation{Endpoint: EndpointAudit, Phase: phase, Status: status, Duration: duration, CompletedAt: completed}
	auditObs := AuditObservation{ScheduledPhase: phase, Status: status, SentEvents: len(payload.EventIDs), ReceiptOK: false}
	if reqErr != nil {
		obs.Error = reqErr.Error()
		obs.ErrorClass = inferObservationErrorClass(obs)
		auditObs.Error = obs.Error
		auditObs.ErrorClass = obs.ErrorClass
		e.recordAudit(phase, completed, auditObs)
		return obs
	}
	obs.Unexpected5xx = status >= 500 && status <= 599
	var receipt struct {
		BatchID    string            `json:"batch_id"`
		Accepted   int               `json:"accepted"`
		Duplicates int               `json:"duplicates"`
		Rejected   []json.RawMessage `json:"rejected"`
	}
	validReceipt := status == http.StatusAccepted && json.Unmarshal(body, &receipt) == nil &&
		receipt.BatchID == payload.BatchID && receipt.Accepted == len(payload.EventIDs) &&
		receipt.Duplicates == 0 && len(receipt.Rejected) == 0
	if validReceipt {
		obs.Legal = true
		auditObs.Accepted = int64(receipt.Accepted)
		auditObs.Duplicates = int64(receipt.Duplicates)
		auditObs.Rejected = len(receipt.Rejected)
		auditObs.ReceiptOK = true
	} else {
		obs.Error = fmt.Sprintf("audit expected 202 accepted=%d, got status=%d body=%s", len(payload.EventIDs), status, truncateBody(body))
		if status == http.StatusAccepted {
			obs.ErrorClass = ErrorClassAuditReceipt
			auditObs.Accepted = int64(receipt.Accepted)
			auditObs.Duplicates = int64(receipt.Duplicates)
			auditObs.Rejected = len(receipt.Rejected)
		} else {
			obs.ErrorClass = ErrorClassHTTPStatus
		}
		auditObs.Error = obs.Error
		auditObs.ErrorClass = obs.ErrorClass
	}
	e.recordAudit(phase, completed, auditObs)
	return obs
}

func (e *roundEngine) startControlledETagChange(ctx context.Context, changeAt time.Time) <-chan struct{} {
	if e.controlledChangeFn != nil {
		return e.controlledChangeFn(ctx, changeAt)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(time.Until(changeAt))
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		e.trustState.mu.Lock()
		defer e.trustState.mu.Unlock()
		rt := e.trustRuntime[0]
		result := PerformControlledBundleChange(ctx, e.cfg.AdminBinary, e.cfg.DatabaseURL, e.stageDir,
			rt.client, rt.token, e.cfg.CAURL, e.trustState.bundleETag)
		if result.NewETag != "" {
			e.trustState.bundleETag = result.NewETag
		}
		e.trustState.metricMu.Lock()
		e.trustState.change = result
		e.trustState.metricMu.Unlock()
	}()
	return done
}

// schedulerSlotHeadroom is the bounded capacity added beyond the number of
// arrivals that can legitimately be in flight for MaxRequestTimeout. A healthy
// service never exhausts slots; a stalled service surfaces explicit
// dispatch_timeout failures once the genuinely bounded capacity is full.
const schedulerSlotHeadroom = 64

// dispatchCapacity is the number of concurrent dispatch slots per endpoint.
// It covers every arrival that can be waiting/in flight within one client
// timeout (ceil(rate * MaxRequestTimeout)) plus bounded headroom, so an
// endpoint with latency near the timeout is never silently dropped by harness
// queue capacity before its own deadline.
func dispatchCapacity(rate float64, maxRequestTimeout time.Duration) int {
	if rate <= 0 {
		return 0
	}
	if maxRequestTimeout <= 0 {
		maxRequestTimeout = 5 * time.Second
	}
	n := int(math.Ceil(rate*maxRequestTimeout.Seconds())) + schedulerSlotHeadroom
	if n < 4 {
		n = 4
	}
	return n
}

func waitUntil(ctx context.Context, target time.Time) bool {
	delay := time.Until(target)
	if delay <= 0 {
		return true
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// dispatchArrival tries to acquire one bounded execution slot for an arrival.
// It keeps the open-loop scheduler non-blocking: each arrival waits only until
// its own request deadline; if no slot is available by then it is recorded as
// an explicit dispatch_timeout failure (never a silent scheduler drop).
func (e *roundEngine) dispatchArrival(runCtx context.Context, endpoint Endpoint, phase Phase,
	scheduledAt time.Time, maxTimeout time.Duration, sem chan struct{}) {
	deadline := scheduledAt.Add(maxTimeout)
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	select {
	case sem <- struct{}{}:
	case <-timer.C:
		e.recordDispatchTimeout(endpoint, phase, scheduledAt, time.Now().UTC(),
			"dispatch capacity exhausted before request deadline")
		return
	case <-runCtx.Done():
		completed := time.Now().UTC()
		detail := "dispatch capacity exhausted before request deadline"
		if completed.Before(deadline) {
			detail = "run context canceled while waiting for dispatch slot: " + runCtx.Err().Error()
		}
		e.recordDispatchTimeout(endpoint, phase, scheduledAt, completed, detail)
		return
	}
	defer func() { <-sem }()
	now := time.Now().UTC()
	if now.After(deadline) {
		e.recordDispatchTimeout(endpoint, phase, scheduledAt, now,
			"capacity slot acquired after request deadline")
		return
	}
	e.collector.RecordDispatchLag(endpoint, phase, now.Sub(scheduledAt))
	reqCtx, cancelReq := context.WithDeadline(runCtx, deadline)
	defer cancelReq()
	obs := e.execute(reqCtx, endpoint, phase)
	e.recordObservation(obs)
}

// runWorkload executes the warmup and measured profile. It returns the actual
// measured-window elapsed seconds (used as the throughput denominator) and the
// wall seconds including post-window drain. Requests completing after the fixed
// measurement window are classified as PhaseDrain and excluded from measured
// legal/throughput/latency statistics.
func (e *roundEngine) runWorkload(ctx context.Context) (float64, float64, error) {
	rates := e.spec.EndpointRates()
	warmupSeconds := e.spec.Warmup.Seconds()
	durationSeconds := e.spec.Duration.Seconds()
	t0 := time.Now().UTC().Add(100 * time.Millisecond)
	warmupEnd := t0.Add(e.spec.Warmup)
	windowEnd := warmupEnd.Add(e.spec.Duration)
	e.windowEnd = windowEnd
	if e.sampler != nil {
		e.sampler.SetMeasureWindow(warmupEnd, windowEnd)
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	changeDone := e.startControlledETagChange(runCtx, warmupEnd.Add(e.spec.Duration/2))
	maxTimeout := e.spec.Thresholds.MaxRequestTimeout
	if maxTimeout <= 0 {
		maxTimeout = 5 * time.Second
	}

	var schedulerWG sync.WaitGroup
	var arrivalWG sync.WaitGroup
	var schedMu sync.Mutex
	var schedErr error
	noteSchedErr := func(err error) {
		if err == nil {
			return
		}
		schedMu.Lock()
		if schedErr == nil {
			schedErr = err
		}
		schedMu.Unlock()
	}
	for _, endpoint := range Endpoints {
		rate := rates[endpoint]
		if rate <= 0 {
			continue
		}
		warmupCount := int(math.Round(rate * warmupSeconds))
		measureCount := int(math.Round(rate * durationSeconds))
		if measureCount < 1 {
			measureCount = 1
		}
		e.collector.RecordOffered(endpoint, PhaseWarmup, warmupCount)
		e.collector.RecordOffered(endpoint, PhaseMeasure, measureCount)
		slots := dispatchCapacity(rate, maxTimeout)
		sem := make(chan struct{}, slots)
		schedulerWG.Add(1)
		go func(endpoint Endpoint, rate float64, warmupCount, measureCount int, sem chan struct{}) {
			defer schedulerWG.Done()
			incomplete := func(phase Phase, remaining, total int, err error) {
				if err == nil {
					err = context.Canceled
				}
				message := fmt.Sprintf("scheduler incomplete for %s [%s]: %d of %d arrivals unscheduled: %v", endpoint, phase, remaining, total, err)
				e.collector.RecordUnscheduled(endpoint, phase, remaining)
				e.collector.AddDiagnostic("%s", message)
				noteSchedErr(fmt.Errorf("%s: %w", message, err))
			}
			schedulePhase := func(count int, start time.Time, phase Phase) bool {
				for i := 0; i < count; i++ {
					target := start.Add(time.Duration(float64(i) / rate * float64(time.Second)))
					if !waitUntil(runCtx, target) {
						incomplete(phase, count-i, count, runCtx.Err())
						return false
					}
					if err := runCtx.Err(); err != nil {
						incomplete(phase, count-i, count, err)
						return false
					}
					e.collector.RecordScheduled(endpoint, phase)
					if endpoint == EndpointAudit {
						e.collector.RecordAuditScheduled(phase, e.spec.AuditBatchSize)
					}
					arrivalWG.Add(1)
					go func(scheduledAt time.Time, phase Phase) {
						defer arrivalWG.Done()
						e.dispatchArrival(runCtx, endpoint, phase, scheduledAt, maxTimeout, sem)
					}(target, phase)
				}
				return true
			}
			if !schedulePhase(warmupCount, t0, PhaseWarmup) {
				if measureCount > 0 {
					incomplete(PhaseMeasure, measureCount, measureCount, runCtx.Err())
				}
				return
			}
			if !schedulePhase(measureCount, warmupEnd, PhaseMeasure) {
				return
			}
		}(endpoint, rate, warmupCount, measureCount, sem)
	}
	// Schedulers finish dispatching at the end of the nominal measured window.
	// Actual elapsed time is measured from the nominal warmup end to the later
	// of the scheduled window end and the actual scheduler completion, so a
	// delayed dispatch cannot shrink the throughput denominator.
	schedulerWG.Wait()
	if err := ctx.Err(); err != nil {
		noteSchedErr(fmt.Errorf("workload context canceled: %w", err))
	}
	if schedErr != nil {
		e.collector.AddDiagnostic("workload scheduling incomplete: %v", schedErr)
	}
	schedulerDone := time.Now().UTC()
	actualWindowEnd := windowEnd
	if schedulerDone.After(actualWindowEnd) {
		actualWindowEnd = schedulerDone
	}
	actualSeconds := actualWindowEnd.Sub(warmupEnd).Seconds()
	if actualSeconds <= 0 {
		actualSeconds = durationSeconds
	}
	arrivalsDone := make(chan struct{})
	go func() {
		arrivalWG.Wait()
		close(arrivalsDone)
	}()
	drainTimeout := maxTimeout + 100*time.Millisecond
	select {
	case <-arrivalsDone:
	case <-time.After(drainTimeout):
		e.collector.AddDiagnostic("measurement drain exceeded %s; canceling in-flight/waiting requests", drainTimeout)
		cancel()
		<-arrivalsDone
	}
	<-changeDone
	wallEnd := time.Now().UTC()
	wallSeconds := wallEnd.Sub(warmupEnd).Seconds()
	if wallSeconds > durationSeconds+1.0 {
		e.collector.AddDiagnostic("measurement requests drained %.3fs past the %.1fs window", wallSeconds-durationSeconds, durationSeconds)
	}
	if schedulerDone.After(windowEnd) {
		e.collector.AddDiagnostic("fixed-rate scheduler finished %.3fs after the measurement window", schedulerDone.Sub(windowEnd).Seconds())
	}
	return actualSeconds, wallSeconds, schedErr
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
