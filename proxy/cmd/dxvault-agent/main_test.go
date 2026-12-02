package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAgentDaemonAuthAndHealth(t *testing.T) {
	d := &agentDaemon{token: "agent-secret", jobs: make(map[string]*agentJob)}
	h := d.auth(d.handleHealth)

	req1 := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	rr1 := httptest.NewRecorder()
	h(rr1, req1)
	if rr1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr1.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req2.Header.Set("Authorization", "Bearer agent-secret")
	rr2 := httptest.NewRecorder()
	h(rr2, req2)
	if rr2.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr2.Code)
	}

	var body map[string]any
	if err := json.Unmarshal(rr2.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "ok" {
		t.Fatalf("unexpected health: %+v", body)
	}
}
