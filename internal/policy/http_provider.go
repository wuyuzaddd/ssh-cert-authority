package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// maxProviderResponseBytes is the shared response size limit for HTTP policy
// providers (OPA and the IdP/CMDB attribute adapter). It keeps OPA's existing
// 1 MiB bound and applies it to the attribute provider as well so timeouts and
// size limits cannot drift between the two. The attribute provider previously
// used 256 KiB; raising it is safe because attribute validation still bounds
// every group and value it returns.
const maxProviderResponseBytes = 1024 * 1024

// httpProviderClient holds the transport settings shared by HTTP policy
// providers: endpoint, timeout/client, headers and the response size limit.
type httpProviderClient struct {
	name    string
	url     string
	client  *http.Client
	headers map[string]string
}

func newHTTPProviderClient(name, url string, timeout time.Duration, client *http.Client, headers map[string]string) *httpProviderClient {
	if client == nil {
		if timeout <= 0 {
			timeout = 2 * time.Second
		}
		client = &http.Client{Timeout: timeout}
	}
	copiedHeaders := make(map[string]string, len(headers))
	for k, v := range headers {
		copiedHeaders[k] = v
	}
	return &httpProviderClient{name: name, url: url, client: client, headers: copiedHeaders}
}

// doJSON POSTs payload and decodes a 2xx JSON response into out. Providers
// differ only in their request envelope and whether unknown response fields are
// rejected (the attribute adapter does; OPA ignores them).
func (c *httpProviderClient) doJSON(ctx context.Context, payload []byte, out any, disallowUnknownFields bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("build %s request: %w", c.name, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s request: %w", c.name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%s returned HTTP %d", c.name, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read %s response: %w", c.name, err)
	}
	if len(body) > maxProviderResponseBytes {
		return fmt.Errorf("%s response exceeds size limit", c.name)
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	if disallowUnknownFields {
		decoder.DisallowUnknownFields()
	}
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("decode %s response: %w", c.name, err)
	}
	return nil
}
