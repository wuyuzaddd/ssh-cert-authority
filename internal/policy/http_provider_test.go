package policy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPProviderClientPostsJSONWithHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("content type = %q", r.Header.Get("Content-Type"))
		}
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("accept = %q", r.Header.Get("Accept"))
		}
		if r.Header.Get("X-Test") != "yes" {
			t.Errorf("X-Test = %q", r.Header.Get("X-Test"))
		}
		var body struct {
			Value string `json:"value"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if body.Value != "ok" {
			t.Errorf("request body = %+v", body)
		}
		_, _ = w.Write([]byte(`{"value":"done"}`))
	}))
	defer server.Close()

	transport := newHTTPProviderClient("test", server.URL, 0, nil, map[string]string{"X-Test": "yes"})
	var out struct {
		Value string `json:"value"`
	}
	if err := transport.doJSON(context.Background(), []byte(`{"value":"ok"}`), &out, false); err != nil {
		t.Fatalf("doJSON: %v", err)
	}
	if out.Value != "done" {
		t.Fatalf("response = %+v", out)
	}
}

func TestHTTPProviderClientRejectsNon2xx(t *testing.T) {
	for _, status := range []int{http.StatusMultipleChoices, http.StatusInternalServerError} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"value":"ignore me"}`))
		}))
		transport := newHTTPProviderClient("test", server.URL, 0, nil, nil)
		var out map[string]any
		err := transport.doJSON(context.Background(), []byte(`{}`), &out, false)
		server.Close()
		if err == nil {
			t.Fatalf("status %d: expected error", status)
		}
		if !strings.Contains(err.Error(), "returned HTTP") {
			t.Fatalf("status %d: error = %v", status, err)
		}
	}
}

func TestHTTPProviderClientResponseSizeLimit(t *testing.T) {
	t.Run("accepts body at limit", func(t *testing.T) {
		body := strings.Repeat(" ", maxProviderResponseBytes-2) + "{}"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		defer server.Close()
		transport := newHTTPProviderClient("test", server.URL, 0, nil, nil)
		var out map[string]any
		if err := transport.doJSON(context.Background(), []byte(`{}`), &out, false); err != nil {
			t.Fatalf("doJSON: %v", err)
		}
	})
	t.Run("rejects body over limit", func(t *testing.T) {
		body := strings.Repeat(" ", maxProviderResponseBytes) + "{}"
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		defer server.Close()
		transport := newHTTPProviderClient("test", server.URL, 0, nil, nil)
		var out map[string]any
		err := transport.doJSON(context.Background(), []byte(`{}`), &out, false)
		if err == nil {
			t.Fatal("expected size limit error")
		}
		if !strings.Contains(err.Error(), "size limit") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestHTTPProviderClientDecodeError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"value":`))
	}))
	defer server.Close()
	transport := newHTTPProviderClient("test", server.URL, 0, nil, nil)
	var out map[string]any
	err := transport.doJSON(context.Background(), []byte(`{}`), &out, false)
	if err == nil {
		t.Fatal("expected decode error")
	}
	if !strings.Contains(err.Error(), "decode test response") {
		t.Fatalf("error = %v", err)
	}
}

func TestHTTPProviderClientUnknownFieldsOption(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"known":"value","extra":true}`))
	}))
	defer server.Close()
	transport := newHTTPProviderClient("test", server.URL, 0, nil, nil)

	var strict struct {
		Known string `json:"known"`
	}
	if err := transport.doJSON(context.Background(), []byte(`{}`), &strict, true); err == nil {
		t.Fatal("expected unknown field error with DisallowUnknownFields")
	}

	var lenient struct {
		Known string `json:"known"`
	}
	if err := transport.doJSON(context.Background(), []byte(`{}`), &lenient, false); err != nil {
		t.Fatalf("doJSON: %v", err)
	}
	if lenient.Known != "value" {
		t.Fatalf("response = %+v", lenient)
	}
}
