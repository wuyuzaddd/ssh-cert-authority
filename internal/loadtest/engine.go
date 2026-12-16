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
	"strings"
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
	seq             map[Endpoint]*atomic.Uint64
	auditBatchSeq   atomic.Uint64
	clients         []*http.Client
	manager         *devicetoken.Manager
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
	switch endpoint {
	case EndpointCreate:
		return e.createRequest(ctx, phase)
	case EndpointStatus:
		return e.statusRequest(ctx, phase)
	case EndpointPending:
		return e.pendingRequest(ctx, phase)
	case EndpointDecision:
		return e.decisionRequest(ctx, phase)
	case EndpointBundle:
		return e.trustRequest(ctx, phase, EndpointBundle)
	case EndpointKRL:
		return e.trustRequest(ctx, phase, EndpointKRL)
	case EndpointAudit:
		return e.auditRequest(ctx, phase)
	default:
		return Observation{Endpoint: endpoint, Phase: phase, Error: "unknown endpoint"}
	}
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
	target := e.ds.Device(targetIdx)
	publicKey, _, err := UniqueSSHPublicKey("create", int(seq))
	if err != nil {
		return Observation{Endpoint: EndpointCreate, Phase: phase, Duration: time.Since(start), Error: err.Error()}
	}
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
	headers := map[string]string{"If-None-Match": `"loadtest-pending-cache"`}
	status, body, _, err := doHTTP(ctx, rt.client, http.MethodGet, e.cfg.CAURL+"/v1/approvals/pending?limit=20", rt.approverToken, "", headers, nil)
	duration := time.Since(start)
	obs := Observation{Endpoint: EndpointPending, Phase: phase, Status: status, Duration: duration}
	if err != nil {
		obs.Error = err.Error()
		return obs
	}
	obs.Unexpected5xx = status >= 500 && status <= 599
	if status == http.StatusNotModified {
		if len(body) != 0 {
			obs.Error = "pending 304 carried a body"
			return obs
		}
		obs.Legal = true
		if phase == PhaseMeasure {
			e.trustState.metricMu.Lock()
			e.trustState.metrics.PendingConditionalSent++
			e.trustState.metrics.PendingConditional304++
			e.trustState.metricMu.Unlock()
		}
		return obs
	}
	var list struct {
		Items      []json.RawMessage `json:"items"`
		ServerTime string            `json:"server_time"`
	}
	if status != http.StatusOK || json.Unmarshal(body, &list) != nil || list.ServerTime == "" {
		obs.Error = fmt.Sprintf("pending list status=%d body=%s", status, truncateBody(body))
		return obs
	}
	obs.Legal = true
	if phase == PhaseMeasure {
		e.trustState.metricMu.Lock()
		e.trustState.metrics.PendingConditionalSent++
		e.trustState.metricMu.Unlock()
	}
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

func (e *roundEngine) auditRequest(ctx context.Context, phase Phase) Observation {
	start := time.Now()
	seq := e.auditBatchSeq.Add(1) - 1
	idx := int(seq) % len(e.auditRuntime)
	rt := e.auditRuntime[idx]
	payload, err := e.auditBuilders[idx].Build(seq, e.spec.AuditBatchSize, time.Now().UTC())
	if err != nil {
		obs := Observation{Endpoint: EndpointAudit, Phase: phase, Duration: time.Since(start), Error: "build batch: " + err.Error()}
		e.collector.RecordAudit(AuditObservation{Phase: phase, ReceiptOK: false, Error: obs.Error})
		return obs
	}
	if err := e.ledger.Add(payload); err != nil {
		obs := Observation{Endpoint: EndpointAudit, Phase: phase, Duration: time.Since(start), Error: "ledger add: " + err.Error()}
		e.collector.RecordAudit(AuditObservation{Phase: phase, ReceiptOK: false, Error: obs.Error})
		return obs
	}
	idem := "load-audit-" + payload.BatchID
	status, body, _, reqErr := doHTTP(ctx, rt.client, http.MethodPost, e.cfg.CAURL+"/v1/audit/events", rt.token, idem, nil, payload.Body)
	duration := time.Since(start)
	obs := Observation{Endpoint: EndpointAudit, Phase: phase, Status: status, Duration: duration}
	auditObs := AuditObservation{Phase: phase, SentEvents: len(payload.EventIDs), ReceiptOK: false}
	if reqErr != nil {
		obs.Error = reqErr.Error()
		auditObs.Error = obs.Error
		e.collector.RecordAudit(auditObs)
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
			auditObs.Accepted = int64(receipt.Accepted)
			auditObs.Duplicates = int64(receipt.Duplicates)
			auditObs.Rejected = len(receipt.Rejected)
		}
		auditObs.Error = obs.Error
	}
	e.collector.RecordAudit(auditObs)
	return obs
}

func (e *roundEngine) startControlledETagChange(ctx context.Context, changeAt time.Time) <-chan struct{} {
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
		result := PerformControlledBundleChange(ctx, e.store, rt.client, rt.token, e.cfg.CAURL, e.trustState.bundleETag)
		if result.NewETag != "" {
			e.trustState.bundleETag = result.NewETag
		}
		e.trustState.metricMu.Lock()
		e.trustState.change = result
		e.trustState.metricMu.Unlock()
	}()
	return done
}

func workerCount(endpoint Endpoint, rate float64) int {
	// Open-loop concurrency headroom: up to one second of arrival rate for
	// interactive endpoints (twice the 500 ms p99 threshold) and 1.5 seconds
	// for audit batches (500 ms p95 / 1 s p99). A healthy run keeps queues
	// near empty; an unhealthy service saturates workers/queues and fails the
	// latency/success assertions rather than silently throttling the offered
	// rate.
	factor := 1.0
	if endpoint == EndpointAudit {
		factor = 1.5
	}
	n := int(math.Ceil(rate * factor))
	if n < 4 {
		n = 4
	}
	if n > 512 {
		n = 512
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

// runWorkload executes the warmup and measured profile, returning wall seconds
// of the measured window.
func (e *roundEngine) runWorkload(ctx context.Context) (float64, float64, error) {
	rates := e.spec.EndpointRates()
	warmupSeconds := e.spec.Warmup.Seconds()
	durationSeconds := e.spec.Duration.Seconds()
	t0 := time.Now().UTC().Add(100 * time.Millisecond)
	warmupEnd := t0.Add(e.spec.Warmup)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	changeDone := e.startControlledETagChange(runCtx, warmupEnd.Add(e.spec.Duration/2))

	var schedulerWG sync.WaitGroup
	var workerWG sync.WaitGroup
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
		workers := workerCount(endpoint, rate)
		queue := make(chan Phase, maxInt(64, workers*2))
		for i := 0; i < workers; i++ {
			workerWG.Add(1)
			go func(endpoint Endpoint, queue <-chan Phase) {
				defer workerWG.Done()
				for phase := range queue {
					if runCtx.Err() != nil {
						obs := Observation{Endpoint: endpoint, Phase: phase, Error: "measurement_drain_timeout"}
						e.collector.Record(obs)
						if endpoint == EndpointAudit {
							e.collector.RecordAudit(AuditObservation{Phase: phase, ReceiptOK: false, Error: obs.Error})
						}
						continue
					}
					obs := e.execute(runCtx, endpoint, phase)
					e.collector.Record(obs)
				}
			}(endpoint, queue)
		}
		schedulerWG.Add(1)
		go func(endpoint Endpoint, rate float64, warmupCount, measureCount int, queue chan Phase) {
			defer schedulerWG.Done()
			defer close(queue)
			dispatch := func(count int, start time.Time, phase Phase) bool {
				for i := 0; i < count; i++ {
					target := start.Add(time.Duration(float64(i) / rate * float64(time.Second)))
					if !waitUntil(runCtx, target) {
						return false
					}
					select {
					case queue <- phase:
					case <-runCtx.Done():
						return false
					default:
						obs := Observation{Endpoint: endpoint, Phase: phase, Error: "scheduler_queue_full"}
						e.collector.Record(obs)
						if endpoint == EndpointAudit {
							e.collector.RecordAudit(AuditObservation{Phase: phase, ReceiptOK: false, Error: obs.Error})
						}
					}
				}
				return true
			}
			if !dispatch(warmupCount, t0, PhaseWarmup) {
				return
			}
			dispatch(measureCount, warmupEnd, PhaseMeasure)
		}(endpoint, rate, warmupCount, measureCount, queue)
	}
	// Wait for schedulers to finish dispatching, then let workers drain.
	// The measure window closes when all measured requests finish.
	schedulerWG.Wait()
	workersDone := make(chan struct{})
	go func() {
		workerWG.Wait()
		close(workersDone)
	}()
	drainTimeout := e.spec.Thresholds.MaxRequestTimeout
	if drainTimeout <= 0 {
		drainTimeout = 5 * time.Second
	}
	select {
	case <-workersDone:
	case <-time.After(drainTimeout):
		e.collector.AddDiagnostic("measurement drain exceeded %s; canceling in-flight/queued requests", drainTimeout)
		cancel()
		<-workersDone
	}
	<-changeDone
	wallEnd := time.Now().UTC()
	// Throughput uses the fixed measurement window from the end of warmup to
	// the scheduled end of the profile. Requests are dispatched at the fixed
	// open-loop times inside that window; latency thresholds (not a shrinking
	// denominator) judge slow completions, while drain/finish wall time is
	// recorded separately in wall_seconds.
	windowSeconds := durationSeconds
	wallSeconds := wallEnd.Sub(warmupEnd).Seconds()
	if wallSeconds > durationSeconds+1.0 {
		e.collector.AddDiagnostic("measurement requests drained %.3fs past the %.1fs window", wallSeconds-durationSeconds, durationSeconds)
	}
	return windowSeconds, wallSeconds, nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

var _ = strings.TrimSpace
