package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProxyDaemonAuthAndHealth(t *testing.T) {
	d := &proxyDaemon{
		token: "super-secret-token",
		jobs:  make(map[string]*daemonJob),
	}
	handler := d.auth(d.handleHealth)

	// Missing token -> 401
	req1 := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	rr1 := httptest.NewRecorder()
	handler(rr1, req1)
	if rr1.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rr1.Code)
	}

	// Wrong token -> 401
	req2 := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req2.Header.Set("Authorization", "Bearer wrong")
	rr2 := httptest.NewRecorder()
	handler(rr2, req2)
	if rr2.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong token, got %d", rr2.Code)
	}

	// Valid token -> 200
	req3 := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	req3.Header.Set("Authorization", "Bearer super-secret-token")
	rr3 := httptest.NewRecorder()
	handler(rr3, req3)
	if rr3.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid token, got %d", rr3.Code)
	}

	var body map[string]any
	if err := json.Unmarshal(rr3.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["status"] != "ok" {
		t.Fatalf("unexpected health body: %+v", body)
	}
}
