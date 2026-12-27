package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
)

func newTestIDP() *mockIDP {
	return &mockIDP{
		token:      "test-token",
		idpGroups:  []string{"team-a"},
		cmdbGroups: []string{"dev"},
		values:     map[string]string{"environment": "compose-dev"},
	}
}

func TestMockIDPRequiresTokenAndReturnsAttributes(t *testing.T) {
	handler := newTestIDP().handler(log.New(io.Discard, "", 0))
	body := []byte(`{"subject_uuid":"11111111-1111-4111-8111-111111111111"}`)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/attributes", bytes.NewReader(body))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/attributes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/attributes", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("attribute status = %d: %s", rec.Code, rec.Body.String())
	}
	var attrs struct {
		IDPGroups  []string          `json:"idp_groups"`
		CMDBGroups []string          `json:"cmdb_groups"`
		Values     map[string]string `json:"values"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &attrs); err != nil {
		t.Fatal(err)
	}
	if len(attrs.IDPGroups) != 1 || attrs.IDPGroups[0] != "team-a" {
		t.Fatalf("idp_groups = %v", attrs.IDPGroups)
	}
	if len(attrs.CMDBGroups) != 1 || attrs.CMDBGroups[0] != "dev" {
		t.Fatalf("cmdb_groups = %v", attrs.CMDBGroups)
	}
	if attrs.Values["environment"] != "compose-dev" {
		t.Fatalf("values = %v", attrs.Values)
	}

	req = httptest.NewRequest(http.MethodPost, "/v1/attributes", bytes.NewReader([]byte(`{`)))
	req.Header.Set("Authorization", "Bearer test-token")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed body status = %d, want 400", rec.Code)
	}
}
