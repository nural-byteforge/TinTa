package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

func TestStatusServer_StatusEndpoint(t *testing.T) {
	cfg := DefaultConfig()
	em := NewEndpointManager([]string{"https://a.com", "https://b.com"}, cfg)
	em.endpoints[0].mu.Lock()
	em.endpoints[0].State = StateHealthy
	em.endpoints[0].EWMA = 120
	em.endpoints[0].mu.Unlock()
	em.endpoints[1].mu.Lock()
	em.endpoints[1].State = StateUnhealthy
	em.endpoints[1].mu.Unlock()

	srv := NewStatusServer(em)
	port, err := srv.Start()
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Stop()

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/status", port))
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		t.Errorf("status code: got %d want 200", resp.StatusCode)
	}

	var status StatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !status.Connected {
		t.Error("connected should be true (one healthy endpoint)")
	}
	if len(status.Endpoints) != 2 {
		t.Errorf("endpoints: got %d want 2", len(status.Endpoints))
	}
	if status.Endpoints[0].State != "healthy" {
		t.Errorf("first endpoint state: got %q want healthy", status.Endpoints[0].State)
	}
	if status.Endpoints[0].EWMAMs != 120 {
		t.Errorf("first endpoint EWMA: got %f want 120", status.Endpoints[0].EWMAMs)
	}
}

func TestStatusServer_RootServesHTML(t *testing.T) {
	cfg := DefaultConfig()
	em := NewEndpointManager([]string{"https://a.com"}, cfg)
	srv := NewStatusServer(em)
	port, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("GET /: got %d want 200", resp.StatusCode)
	}
	ct := resp.Header.Get("Content-Type")
	if ct != "text/html; charset=utf-8" {
		t.Errorf("Content-Type: got %q", ct)
	}
}
