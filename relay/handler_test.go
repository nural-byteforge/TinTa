package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// mockTransport is a RoundTripper that intercepts requests to test servers
type mockTransport struct {
	roundTripFn func(*http.Request) (*http.Response, error)
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return m.roundTripFn(req)
}

func TestHealthHandler_Returns200AndOK(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	w := httptest.NewRecorder()
	healthHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var resp map[string]string
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatalf("response is not valid JSON: %v", err)
	}
	if resp["status"] != "ok" {
		t.Errorf("expected {status:ok}, got %v", resp)
	}
}

func TestRelayHandler_RejectNonPost(t *testing.T) {
	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	req := httptest.NewRequest(http.MethodGet, "/relay", nil)
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", w.Code)
	}
}

func TestRelayHandler_RejectBadJSON(t *testing.T) {
	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewBufferString("not-json"))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "bad_url" {
		t.Errorf("expected bad_url, got %q", resp.Error)
	}
}

func TestRelayHandler_RejectWrongKey(t *testing.T) {
	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("correct-key", lim, &http.Client{})

	body, _ := json.Marshal(RelayRequest{Key: "wrong-key", Method: "GET", URL: "https://example.com"})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "unauthorized" {
		t.Errorf("expected unauthorized, got %q", resp.Error)
	}
}

func TestRelayHandler_BlocksSSRFTarget(t *testing.T) {
	lim := NewRateLimiter(100, time.Minute)
	h := relayHandler("key", lim, &http.Client{})

	body, _ := json.Marshal(RelayRequest{Key: "key", Method: "GET", URL: "http://192.168.1.1/admin"})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h(w, req)

	// Handler returns HTTP 200 with error in JSON body (relay protocol envelope)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 envelope, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "ssrf_blocked" {
		t.Errorf("expected ssrf_blocked, got %q", resp.Error)
	}
}

func TestRelayHandler_RateLimitExceeded(t *testing.T) {
	lim := NewRateLimiter(0, time.Minute) // limit=0, always exceeded
	h := relayHandler("key", lim, &http.Client{})

	body, _ := json.Marshal(RelayRequest{Key: "key", Method: "GET", URL: "https://example.com"})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "quota_exceeded" {
		t.Errorf("expected quota_exceeded, got %q", resp.Error)
	}
}

func TestRelayHandler_SingleRequestSuccess(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("ok"))
	}))
	defer target.Close()

	lim := NewRateLimiter(100, time.Minute)
	client := &http.Client{
		Transport: &mockTransport{
			roundTripFn: func(req *http.Request) (*http.Response, error) {
				return target.Client().Do(req)
			},
		},
	}
	h := relayHandler("key", lim, client)

	// Use a public domain that won't be SSRF-blocked
	body, _ := json.Marshal(RelayRequest{Key: "key", Method: "GET", URL: "https://example.com"})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(body))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var resp RelayResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if resp.Error != "" {
		t.Fatalf("unexpected error: %s", resp.Error)
	}
	if resp.Status != 200 {
		t.Errorf("expected relay status 200, got %d", resp.Status)
	}
}

func TestRelayHandler_BatchRequest(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("batch-ok"))
	}))
	defer target.Close()

	lim := NewRateLimiter(100, time.Minute)
	client := &http.Client{
		Transport: &mockTransport{
			roundTripFn: func(req *http.Request) (*http.Response, error) {
				return target.Client().Do(req)
			},
		},
	}
	h := relayHandler("key", lim, client)

	// Use public domains that won't be SSRF-blocked
	reqBody, _ := json.Marshal(RelayRequest{
		Key: "key",
		Batch: []BatchItem{
			{Method: "GET", URL: "https://example.com"},
			{Method: "GET", URL: "https://example.org"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(reqBody))
	w := httptest.NewRecorder()
	h(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
	var resp BatchResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 batch results, got %d", len(resp.Results))
	}
	for i, r := range resp.Results {
		if r.Error != "" {
			t.Errorf("batch item %d: unexpected error %q", i, r.Error)
		}
		if r.Status != 200 {
			t.Errorf("batch item %d: expected status 200, got %d", i, r.Status)
		}
	}
}

func TestRelayHandler_BatchSSRFBlockedPerItem(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer target.Close()

	lim := NewRateLimiter(100, time.Minute)
	client := &http.Client{
		Transport: &mockTransport{
			roundTripFn: func(req *http.Request) (*http.Response, error) {
				return target.Client().Do(req)
			},
		},
	}
	h := relayHandler("key", lim, client)

	// First item is a safe public domain, second is SSRF-blocked
	reqBody, _ := json.Marshal(RelayRequest{
		Key: "key",
		Batch: []BatchItem{
			{Method: "GET", URL: "https://example.com"},
			{Method: "GET", URL: "http://10.0.0.1/"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/relay", bytes.NewReader(reqBody))
	w := httptest.NewRecorder()
	h(w, req)

	var resp BatchResponse
	json.NewDecoder(w.Body).Decode(&resp)
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}
	if resp.Results[0].Error != "" {
		t.Errorf("item 0: expected success, got error %q", resp.Results[0].Error)
	}
	if resp.Results[1].Error != "ssrf_blocked" {
		t.Errorf("item 1: expected ssrf_blocked, got %q", resp.Results[1].Error)
	}
}
