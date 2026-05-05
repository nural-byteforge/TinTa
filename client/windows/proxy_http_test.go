package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// mockGAS starts a test server that behaves like a GAS endpoint.
func mockGAS(t *testing.T, handler func(req TintaRequest) TintaResponse) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req TintaRequest
		json.NewDecoder(r.Body).Decode(&req)
		resp := handler(req)
		json.NewEncoder(w).Encode(resp)
	}))
}

func startHTTPProxy(t *testing.T, em *EndpointManager, mitm *MITMCertProvider) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxy := NewHTTPProxy(em, mitm, "testkey")
	go proxy.Serve(ln)
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func TestHTTPProxy_PlainHTTP(t *testing.T) {
	gas := mockGAS(t, func(req TintaRequest) TintaResponse {
		if req.M != "GET" {
			t.Errorf("expected GET, got %s", req.M)
		}
		if req.U != "http://example.com/path" {
			t.Errorf("unexpected URL: %s", req.U)
		}
		return TintaResponse{S: 200, H: map[string]string{"X-Test": "ok"}, B: "aGVsbG8="}
	})
	defer gas.Close()

	cfg := DefaultConfig()
	cfg.RequestTimeoutS = 5
	em := NewEndpointManager([]string{gas.URL}, cfg)

	_, caCert, _, _, _ := GenerateCA()
	mitm := NewMITMCertProvider(nil, caCert)

	proxyAddr := startHTTPProxy(t, em, mitm)

	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(mustURL("http://" + proxyAddr))}}
	resp, err := client.Get("http://example.com/path")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != 200 {
		t.Errorf("status: got %d want 200", resp.StatusCode)
	}
	if string(body) != "hello" {
		t.Errorf("body: got %q want hello", body)
	}
	if resp.Header.Get("X-Test") != "ok" {
		t.Error("X-Test header missing")
	}
}

func TestHTTPProxy_HopByHopHeadersStripped(t *testing.T) {
	gas := mockGAS(t, func(req TintaRequest) TintaResponse {
		if _, ok := req.H["Proxy-Connection"]; ok {
			t.Error("Proxy-Connection should be stripped")
		}
		return TintaResponse{S: 200, H: map[string]string{}, B: ""}
	})
	defer gas.Close()

	cfg := DefaultConfig()
	cfg.RequestTimeoutS = 5
	em := NewEndpointManager([]string{gas.URL}, cfg)
	_, caCert, _, _, _ := GenerateCA()
	proxyAddr := startHTTPProxy(t, em, NewMITMCertProvider(nil, caCert))

	// Raw TCP request with Proxy-Connection header
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nProxy-Connection: keep-alive\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

