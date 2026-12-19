package loadtest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"

	contract "sshca.local/contract"
)

// TrustInitial is the observed trust state before the workload starts.
type TrustInitial struct {
	BundleETag    string `json:"bundle_etag"`
	BundleVersion int    `json:"bundle_version"`
	KRLEtag       string `json:"krl_etag"`
	KRLBytes      int    `json:"krl_bytes"`
}

func doAuthorizedGET(ctx context.Context, client *http.Client, token, rawURL string, ifNoneMatch string) (int, []byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if ifNoneMatch != "" {
		req.Header.Set("If-None-Match", ifNoneMatch)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	return resp.StatusCode, body, resp.Header, nil
}

// ValidateBundleJSON checks the 200 bundle body is the contract CA public key
// bundle with at least one ACTIVE key.
func ValidateBundleJSON(body []byte) (int, error) {
	var bundle contract.CAPublicKeyBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return 0, fmt.Errorf("decode CA public key bundle: %w", err)
	}
	if bundle.BundleVersion < 1 {
		return bundle.BundleVersion, fmt.Errorf("bundle_version = %d, want >= 1", bundle.BundleVersion)
	}
	active := 0
	for _, key := range bundle.Keys {
		if key.Status == contract.CAKeyStatusActive {
			active++
		}
	}
	if active == 0 {
		return bundle.BundleVersion, fmt.Errorf("bundle has no ACTIVE CA key")
	}
	if len(bundle.Keys) == 0 {
		return bundle.BundleVersion, fmt.Errorf("bundle has no keys")
	}
	return bundle.BundleVersion, nil
}

// ValidateKRLBytes checks the KRL response starts with the OpenSSH KRL magic.
func ValidateKRLBytes(body []byte) error {
	if len(body) < 6 || string(body[:6]) != "SSHKRL" {
		return fmt.Errorf("KRL body does not start with SSHKRL")
	}
	return nil
}

// FetchTrustInitial reads the initial bundle/KRL over the external API and
// verifies their bodies/headers.
func FetchTrustInitial(ctx context.Context, client *http.Client, token, caURL string) (*TrustInitial, error) {
	status, body, headers, err := doAuthorizedGET(ctx, client, token, strings.TrimRight(caURL, "/")+"/v1/ca/public-keys", "")
	if err != nil {
		return nil, fmt.Errorf("initial bundle GET: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("initial bundle status = %d, want 200: %s", status, truncateBody(body))
	}
	etag := headers.Get("ETag")
	if etag == "" {
		return nil, fmt.Errorf("initial bundle response has no ETag")
	}
	version, err := ValidateBundleJSON(body)
	if err != nil {
		return nil, err
	}
	status, krlBody, krlHeaders, err := doAuthorizedGET(ctx, client, token, strings.TrimRight(caURL, "/")+"/v1/revocations/krl", "")
	if err != nil {
		return nil, fmt.Errorf("initial KRL GET: %w", err)
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("initial KRL status = %d, want 200: %s", status, truncateBody(krlBody))
	}
	krlEtag := krlHeaders.Get("ETag")
	if krlEtag == "" {
		return nil, fmt.Errorf("initial KRL response has no ETag")
	}
	if err := ValidateKRLBytes(krlBody); err != nil {
		return nil, err
	}
	return &TrustInitial{BundleETag: etag, BundleVersion: version, KRLEtag: krlEtag, KRLBytes: len(krlBody)}, nil
}

// PerformControlledBundleChange advances the bundle through the external
// administrative CLI (`ca-admin bundle generate`, the T147/T148 admin seam)
// rather than calling the in-process domain service, then proves over the
// external HTTP/mTLS API that the first probe returns 200 + a new ETag/body and
// the following matching conditional probe returns empty 304.
func PerformControlledBundleChange(ctx context.Context, adminBinary, databaseURL, stageDir string,
	client *http.Client, token, caURL, oldETag string) *ETagChangeResult {
	result := &ETagChangeResult{Attempted: true, OldETag: oldETag}
	if strings.TrimSpace(adminBinary) == "" {
		adminBinary = "ca-admin"
	}
	if strings.TrimSpace(stageDir) == "" {
		stageDir = os.TempDir()
	}
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		result.Error = fmt.Sprintf("create admin staging directory: %v", err)
		return result
	}
	out, err := os.CreateTemp(stageDir, "controlled-bundle-*.json")
	if err != nil {
		result.Error = fmt.Sprintf("create controlled bundle output file: %v", err)
		return result
	}
	outputPath := out.Name()
	if err := out.Close(); err != nil {
		_ = os.Remove(outputPath)
		result.Error = fmt.Sprintf("close controlled bundle output file: %v", err)
		return result
	}
	defer func() { _ = os.Remove(outputPath) }()

	cmd := exec.CommandContext(ctx, adminBinary, "--actor", "loadtest-harness", "bundle", "generate",
		"--output", outputPath, "--reason", "controlled ETag change during performance measurement")
	env := os.Environ()
	if databaseURL != "" {
		filtered := env[:0]
		for _, kv := range env {
			if !strings.HasPrefix(kv, "SSHCA_DATABASE_URL=") {
				filtered = append(filtered, kv)
			}
		}
		env = append(filtered, "SSHCA_DATABASE_URL="+databaseURL)
	}
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		result.Error = fmt.Sprintf("ca-admin bundle generate failed: %v: %s", err, truncateBody(stderr.Bytes()))
		return result
	}
	var newETag string
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "bundle_etag:"); ok {
			newETag = strings.TrimSpace(value)
			break
		}
	}
	if newETag == "" {
		result.Error = fmt.Sprintf("ca-admin bundle generate did not report bundle_etag: %s", truncateBody(stdout.Bytes()))
		return result
	}
	result.NewETag = newETag
	if newETag == oldETag {
		result.Error = fmt.Sprintf("bundle ETag did not change (old=%q new=%q)", oldETag, newETag)
		return result
	}
	status, body, headers, err := doAuthorizedGET(ctx, client, token, strings.TrimRight(caURL, "/")+"/v1/ca/public-keys", "")
	if err != nil {
		result.Error = fmt.Sprintf("first probe after change: %v", err)
		return result
	}
	gotETag := headers.Get("ETag")
	if status != http.StatusOK || gotETag != newETag {
		result.Error = fmt.Sprintf("first probe after change status=%d etag=%q, want 200 etag=%q", status, gotETag, newETag)
		return result
	}
	if _, err := ValidateBundleJSON(body); err != nil {
		result.Error = fmt.Sprintf("first probe body invalid: %v", err)
		return result
	}
	result.First200OK = true
	status, body, headers, err = doAuthorizedGET(ctx, client, token, strings.TrimRight(caURL, "/")+"/v1/ca/public-keys", newETag)
	if err != nil {
		result.Error = fmt.Sprintf("conditional probe after change: %v", err)
		return result
	}
	if status != http.StatusNotModified || len(body) != 0 || headers.Get("ETag") != newETag {
		result.Error = fmt.Sprintf("conditional probe after change status=%d body=%d etag=%q, want 304 empty etag=%q",
			status, len(body), headers.Get("ETag"), newETag)
		return result
	}
	result.Next304OK = true
	return result
}

func truncateBody(body []byte) string {
	const max = 256
	if len(body) > max {
		body = body[:max]
	}
	return strings.TrimSpace(string(body))
}
