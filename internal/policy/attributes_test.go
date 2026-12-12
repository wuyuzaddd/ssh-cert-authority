package policy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPAttributeProvider(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Adapter") != "cmdb" {
			t.Errorf("missing adapter header")
		}
		_, _ = io.WriteString(w, `{"idp_groups":["team-a"],"cmdb_groups":["dev"],"values":{"env":"dev"}}`)
	}))
	defer server.Close()
	provider, err := NewHTTPAttributeProvider(HTTPAttributeConfig{
		URL:     server.URL,
		Headers: map[string]string{"X-Adapter": "cmdb"},
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	attrs, err := provider.Lookup(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if len(attrs.IDPGroups) != 1 || attrs.IDPGroups[0] != "team-a" {
		t.Fatalf("idp groups = %v", attrs.IDPGroups)
	}
	if len(attrs.CMDBGroups) != 1 || attrs.CMDBGroups[0] != "dev" {
		t.Fatalf("cmdb groups = %v", attrs.CMDBGroups)
	}
	if attrs.Values["env"] != "dev" {
		t.Fatalf("values = %v", attrs.Values)
	}
}

func TestHTTPAttributeProviderFailClosed(t *testing.T) {
	tests := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{
			name: "http 503",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		},
		{
			name: "malformed json",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"idp_groups":`)
			},
		},
		{
			name: "unknown decision field",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"idp_groups":["a"],"decision":"ALLOW"}`)
			},
		},
		{
			name: "empty group",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, `{"cmdb_groups":[""]}`)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			defer server.Close()
			provider, _ := NewHTTPAttributeProvider(HTTPAttributeConfig{URL: server.URL})
			if _, err := provider.Lookup(context.Background(), baseInput()); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestHTTPAttributeProviderAcceptsResponseAboveLegacyLimit(t *testing.T) {
	// The HTTP attribute provider and OPA share one response limit of 1 MiB.
	// 300 KiB used to be rejected by the attribute provider's 256 KiB limit.
	body := strings.Repeat(" ", 300*1024) + `{"idp_groups":["team-a"]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	provider, err := NewHTTPAttributeProvider(HTTPAttributeConfig{URL: server.URL})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	attrs, err := provider.Lookup(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if len(attrs.IDPGroups) != 1 || attrs.IDPGroups[0] != "team-a" {
		t.Fatalf("idp groups = %v", attrs.IDPGroups)
	}
}

func TestHTTPAttributeProviderRejectsResponseOverSharedLimit(t *testing.T) {
	body := strings.Repeat(" ", 1024*1024) + `{"idp_groups":["team-a"]}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	provider, err := NewHTTPAttributeProvider(HTTPAttributeConfig{URL: server.URL})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if _, err := provider.Lookup(context.Background(), baseInput()); err == nil {
		t.Fatal("expected size limit error")
	} else if !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("error = %v, want size limit", err)
	}
}

func TestHTTPAttributeProviderZeroValueFailsClosed(t *testing.T) {
	var provider HTTPAttributeProvider
	if _, err := provider.Lookup(context.Background(), baseInput()); err == nil {
		t.Fatal("expected uninitialized provider error")
	}
}

func TestHTTPAttributeProviderRequiresURL(t *testing.T) {
	if _, err := NewHTTPAttributeProvider(HTTPAttributeConfig{}); err == nil {
		t.Fatal("expected URL validation error")
	}
}

func TestStaticAttributeProviderMerges(t *testing.T) {
	provider := StaticAttributeProvider{
		BySubject: map[string]Attributes{
			subjectUUID: {IDPGroups: []string{"team-a"}},
		},
		ByTarget: map[string]Attributes{
			targetUUID: {CMDBGroups: []string{"dev", "team-a"}},
		},
	}
	attrs, err := provider.Lookup(context.Background(), baseInput())
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if len(attrs.IDPGroups) != 1 || len(attrs.CMDBGroups) != 2 {
		t.Fatalf("attrs = %+v", attrs)
	}
}
