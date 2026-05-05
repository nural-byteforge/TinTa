package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func makeManager(urls ...string) *EndpointManager {
	cfg := DefaultConfig()
	return NewEndpointManager(urls, cfg)
}

func TestNewEndpointManager_AllHealthy(t *testing.T) {
	m := makeManager("https://a.com", "https://b.com")
	if len(m.endpoints) != 2 {
		t.Fatalf("expected 2 endpoints, got %d", len(m.endpoints))
	}
	for _, ep := range m.endpoints {
		if ep.State != StateHealthy {
			t.Errorf("expected healthy, got %v", ep.State)
		}
	}
}

func TestRecordFailure_ThreeConsecFails_BecomesUnhealthy(t *testing.T) {
	m := makeManager("https://a.com")
	ep := m.endpoints[0]

	m.recordFailure(ep, nil)
	if ep.State != StateHealthy {
		t.Error("should still be healthy after 1 failure")
	}
	m.recordFailure(ep, nil)
	if ep.State != StateHealthy {
		t.Error("should still be healthy after 2 failures")
	}
	m.recordFailure(ep, nil)
	if ep.State != StateUnhealthy {
		t.Errorf("should be unhealthy after 3 failures, got %v", ep.State)
	}
	if ep.RetestAt.IsZero() {
		t.Error("RetestAt should be set when going unhealthy")
	}
}

func TestRecordFailure_QuotaExceeded(t *testing.T) {
	m := makeManager("https://a.com")
	ep := m.endpoints[0]
	m.recordFailure(ep, errQuotaExceeded)
	if ep.State != StateQuotaExhausted {
		t.Errorf("quota_exceeded error should set StateQuotaExhausted, got %v", ep.State)
	}
}

func TestRecordSuccess_ResetsConsecFails(t *testing.T) {
	m := makeManager("https://a.com")
	ep := m.endpoints[0]
	m.recordFailure(ep, nil)
	m.recordFailure(ep, nil)
	m.recordSuccess(ep, 100*time.Millisecond)
	if ep.ConsecFails != 0 {
		t.Errorf("ConsecFails should reset to 0, got %d", ep.ConsecFails)
	}
	if ep.State != StateHealthy {
		t.Errorf("State should be healthy, got %v", ep.State)
	}
}

func TestEWMA_UpdatesOnSuccess(t *testing.T) {
	m := makeManager("https://a.com")
	ep := m.endpoints[0]
	// EWMA starts at 0; first sample sets it to sample * alpha
	m.recordSuccess(ep, 200*time.Millisecond)
	if ep.EWMA <= 0 {
		t.Errorf("EWMA should be > 0 after success, got %f", ep.EWMA)
	}
	first := ep.EWMA
	m.recordSuccess(ep, 100*time.Millisecond)
	// new sample is lower, EWMA should decrease
	if ep.EWMA >= first {
		t.Errorf("EWMA should decrease when new sample is lower: was %f, now %f", first, ep.EWMA)
	}
}

func TestSelectEndpoints_PrefersLowestLatency(t *testing.T) {
	m := makeManager("https://fast.com", "https://slow.com")
	m.endpoints[0].EWMA = 50  // fast
	m.endpoints[1].EWMA = 200 // slow

	primary, hedge := m.selectEndpoints()
	if primary == nil {
		t.Fatal("primary should not be nil")
	}
	if primary.URL != "https://fast.com" {
		t.Errorf("primary: got %q want fast.com", primary.URL)
	}
	if hedge == nil {
		t.Fatal("hedge should not be nil")
	}
	if hedge.URL != "https://slow.com" {
		t.Errorf("hedge: got %q want slow.com", hedge.URL)
	}
}

func TestSelectEndpoints_SkipsUnhealthy(t *testing.T) {
	m := makeManager("https://a.com", "https://b.com", "https://c.com")
	m.endpoints[0].State = StateUnhealthy
	m.endpoints[1].EWMA = 100
	m.endpoints[2].EWMA = 200

	primary, _ := m.selectEndpoints()
	if primary == nil {
		t.Fatal("primary should not be nil")
	}
	if primary.URL == "https://a.com" {
		t.Error("unhealthy endpoint should not be selected as primary")
	}
}

func TestSelectEndpoints_FallsBackToUnhealthy(t *testing.T) {
	m := makeManager("https://a.com")
	m.endpoints[0].State = StateUnhealthy

	primary, _ := m.selectEndpoints()
	if primary == nil {
		t.Fatal("should fall back to unhealthy endpoint when no healthy ones exist")
	}
}

func TestEndpointStatus_String(t *testing.T) {
	if StateHealthy.String() != "healthy" {
		t.Errorf("got %q", StateHealthy.String())
	}
	if StateUnhealthy.String() != "unhealthy" {
		t.Errorf("got %q", StateUnhealthy.String())
	}
	if StateQuotaExhausted.String() != "quota_exhausted" {
		t.Errorf("got %q", StateQuotaExhausted.String())
	}
}

func TestSend_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: "aGVsbG8="})
	}))
	defer srv.Close()

	m := makeManager(srv.URL)
	req := TintaRequest{K: "k", V: 1, RID: "x", M: "GET", U: "https://example.com", H: map[string]string{}, B: "", R: true}
	resp, err := m.Send(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.S != 200 {
		t.Errorf("S: got %d want 200", resp.S)
	}
}

func TestSend_Hedges_WhenPrimaryIsSlow(t *testing.T) {
	var callCount int64

	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&callCount, 1)
		time.Sleep(200 * time.Millisecond) // slow
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: ""})
	}))
	defer primary.Close()

	hedge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&callCount, 1)
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: ""})
	}))
	defer hedge.Close()

	cfg := DefaultConfig()
	cfg.HedgeDelayMs = 50 // short hedge delay for test
	cfg.RequestTimeoutS = 5
	m := NewEndpointManager([]string{primary.URL, hedge.URL}, cfg)
	m.endpoints[0].EWMA = 1 // primary has lower EWMA (picked first)
	m.endpoints[1].EWMA = 2

	req := TintaRequest{K: "k", V: 1, RID: "x", M: "GET", U: "https://example.com", H: map[string]string{}, B: "", R: true}
	start := time.Now()
	resp, err := m.Send(context.Background(), req)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.S != 200 {
		t.Errorf("S: got %d", resp.S)
	}
	// hedge responded fast; total should be well under primary's 200ms
	if elapsed > 150*time.Millisecond {
		t.Errorf("hedging should have returned faster, took %v", elapsed)
	}
	if atomic.LoadInt64(&callCount) < 2 {
		t.Error("both primary and hedge should have been called")
	}
}

// TestSend_HedgeCancellation_DoesNotPenaliseLoser verifies that when the
// winning goroutine cancels the shared context, the losing (hedge) endpoint
// is NOT recorded as failed — it was cancelled by our own code, not by a
// network error. This was the root cause of all endpoints going unhealthy
// under high-latency conditions (e.g. users in Iran where every request
// triggers hedging and the losing endpoint accumulated phantom failures).
func TestSend_HedgeCancellation_DoesNotPenaliseLoser(t *testing.T) {
	// primary is slow — hedge fires and responds first, then primary gets cancelled
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: ""})
	}))
	defer primary.Close()

	hedge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(TintaResponse{S: 200, H: map[string]string{}, B: ""})
	}))
	defer hedge.Close()

	cfg := DefaultConfig()
	cfg.HedgeDelayMs = 50
	cfg.RequestTimeoutS = 5
	m := NewEndpointManager([]string{primary.URL, hedge.URL}, cfg)
	m.endpoints[0].EWMA = 1
	m.endpoints[1].EWMA = 2

	req := TintaRequest{K: "k", V: 1, RID: "x", M: "GET", U: "https://example.com", H: map[string]string{}, B: "", R: true}

	// Send 5 requests — hedge wins every time (primary is slow).
	// Primary should accumulate NO ConsecFails from context cancellations.
	for i := 0; i < 5; i++ {
		_, err := m.Send(context.Background(), req)
		if err != nil {
			t.Fatalf("request %d: unexpected error: %v", i, err)
		}
	}

	// Give goroutines a moment to finish recording
	time.Sleep(50 * time.Millisecond)

	m.endpoints[0].mu.Lock()
	primaryFails := m.endpoints[0].ConsecFails
	primaryState := m.endpoints[0].State
	m.endpoints[0].mu.Unlock()

	if primaryState != StateHealthy {
		t.Errorf("primary should still be healthy after being cancelled by hedge, got %v (ConsecFails=%d)", primaryState, primaryFails)
	}
	if primaryFails > 0 {
		t.Errorf("primary ConsecFails should be 0 after cancellation, got %d", primaryFails)
	}
}

func TestSend_QuotaExceededError_MarksEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(TintaResponse{E: "quota_exceeded"})
	}))
	defer srv.Close()

	m := makeManager(srv.URL)
	req := TintaRequest{K: "k", V: 1, RID: "x", M: "GET", U: "https://example.com", H: map[string]string{}, B: "", R: true}
	resp, err := m.Send(context.Background(), req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.E != "quota_exceeded" {
		t.Errorf("expected quota_exceeded in response")
	}
	if m.endpoints[0].State != StateQuotaExhausted {
		t.Errorf("endpoint should be quota_exhausted, got %v", m.endpoints[0].State)
	}
}
