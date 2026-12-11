package policy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Attributes are identity/asset attributes supplied by an IdP or CMDB adapter.
// They are matching inputs only: an adapter never returns ALLOW/DENY and cannot
// on its own authorize an issuance.
//
// IDPGroups are subject groups from the IdP; CMDBGroups are target groups from
// the CMDB. Policy rules match them separately so a target group can require
// both a CMDB target classification and an IdP subject group.
type Attributes struct {
	IDPGroups  []string `json:"idp_groups,omitempty"`
	CMDBGroups []string `json:"cmdb_groups,omitempty"`
	// Values is optional free-form context (for example owner or environment).
	// It is not currently used for authorization; policies must not infer an
	// ALLOW from an unknown attribute.
	Values map[string]string `json:"values,omitempty"`
}

// AttributeProvider enriches a policy input. Implementations MUST return an
// error when the IdP/CMDB is unavailable or the answer is malformed; the YAML
// provider converts that error into a fail-closed DENY.
type AttributeProvider interface {
	Lookup(ctx context.Context, input Input) (Attributes, error)
}

// AttributeProviderFunc adapts a function to AttributeProvider.
type AttributeProviderFunc func(ctx context.Context, input Input) (Attributes, error)

// Lookup implements AttributeProvider.
func (f AttributeProviderFunc) Lookup(ctx context.Context, input Input) (Attributes, error) {
	if f == nil {
		return Attributes{}, errors.New("attribute provider is nil")
	}
	return f(ctx, input)
}

// StaticAttributeProvider is useful for tests and for small deployments where
// CMDB data is materialized into the CA configuration. Keys are Subject UUID
// and Target UUID; values are merged.
type StaticAttributeProvider struct {
	BySubject map[string]Attributes
	ByTarget  map[string]Attributes
}

// Lookup implements AttributeProvider.
func (s StaticAttributeProvider) Lookup(_ context.Context, input Input) (Attributes, error) {
	var out Attributes
	merge := func(attrs Attributes) {
		out.IDPGroups = dedupePreserveOrder(append(out.IDPGroups, attrs.IDPGroups...))
		out.CMDBGroups = dedupePreserveOrder(append(out.CMDBGroups, attrs.CMDBGroups...))
		if len(attrs.Values) > 0 {
			if out.Values == nil {
				out.Values = make(map[string]string, len(attrs.Values))
			}
			for k, v := range attrs.Values {
				out.Values[k] = v
			}
		}
	}
	if s.BySubject != nil {
		merge(s.BySubject[input.SubjectUUID])
	}
	if s.ByTarget != nil {
		merge(s.ByTarget[input.TargetUUID])
	}
	return out, nil
}

// HTTPAttributeConfig configures an IdP/CMDB HTTP adapter.
type HTTPAttributeConfig struct {
	URL     string
	Timeout time.Duration
	Headers map[string]string
	Client  *http.Client
}

// HTTPAttributeProvider POSTs the policy input to an IdP/CMDB attribute
// endpoint and decodes idp_groups/cmdb_groups. It never interprets a decision
// field.
type HTTPAttributeProvider struct {
	url     string
	client  *http.Client
	headers map[string]string
}

const maxAttributeResponseBytes = 256 * 1024

// NewHTTPAttributeProvider validates configuration and returns an adapter.
func NewHTTPAttributeProvider(cfg HTTPAttributeConfig) (*HTTPAttributeProvider, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, errors.New("attribute provider URL is required")
	}
	client := cfg.Client
	if client == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = 2 * time.Second
		}
		client = &http.Client{Timeout: timeout}
	}
	headers := make(map[string]string, len(cfg.Headers))
	for k, v := range cfg.Headers {
		headers[k] = v
	}
	return &HTTPAttributeProvider{url: cfg.URL, client: client, headers: headers}, nil
}

// Lookup implements AttributeProvider.
func (p *HTTPAttributeProvider) Lookup(ctx context.Context, input Input) (Attributes, error) {
	if p == nil {
		return Attributes{}, errors.New("attribute provider is nil")
	}
	payload, err := json.Marshal(opaInputFrom(input))
	if err != nil {
		return Attributes{}, fmt.Errorf("encode attribute request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url, bytes.NewReader(payload))
	if err != nil {
		return Attributes{}, fmt.Errorf("build attribute request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return Attributes{}, fmt.Errorf("attribute provider request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return Attributes{}, fmt.Errorf("attribute provider returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAttributeResponseBytes+1))
	if err != nil {
		return Attributes{}, fmt.Errorf("read attribute response: %w", err)
	}
	if len(body) > maxAttributeResponseBytes {
		return Attributes{}, errors.New("attribute response exceeds size limit")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var attrs Attributes
	if err := decoder.Decode(&attrs); err != nil {
		return Attributes{}, fmt.Errorf("decode attribute response: %w", err)
	}
	if err := validateAttributes(attrs); err != nil {
		return Attributes{}, err
	}
	return attrs, nil
}

func validateAttributes(attrs Attributes) error {
	if len(attrs.IDPGroups) > 32 || len(attrs.CMDBGroups) > 32 {
		return errors.New("attribute group list exceeds limit")
	}
	for _, group := range append(append([]string(nil), attrs.IDPGroups...), attrs.CMDBGroups...) {
		if strings.TrimSpace(group) == "" || len(group) > 128 {
			return fmt.Errorf("invalid attribute group %q", group)
		}
	}
	if len(attrs.Values) > 64 {
		return errors.New("attribute value map exceeds limit")
	}
	for key, value := range attrs.Values {
		if len(key) > 128 || len(value) > 512 {
			return fmt.Errorf("attribute value %q exceeds limit", key)
		}
	}
	return nil
}
