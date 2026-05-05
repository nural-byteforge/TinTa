package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchURL_GetSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("hello"))
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{Method: "GET", URL: srv.URL}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if result.Status != 200 {
		t.Errorf("expected status 200, got %d", result.Status)
	}
	decoded, err := base64.StdEncoding.DecodeString(result.Body)
	if err != nil {
		t.Fatalf("body is not valid base64: %v", err)
	}
	if string(decoded) != "hello" {
		t.Errorf("expected body 'hello', got %q", string(decoded))
	}
}

func TestFetchURL_PostWithBody(t *testing.T) {
	var received []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received, _ = io.ReadAll(r.Body)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	bodyB64 := base64.StdEncoding.EncodeToString([]byte(`{"test":true}`))
	result := fetchURL(BatchItem{
		Method:      "POST",
		URL:         srv.URL,
		Body:        bodyB64,
		ContentType: "application/json",
	}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if string(received) != `{"test":true}` {
		t.Errorf("expected forwarded body, got %q", string(received))
	}
}

func TestFetchURL_BadURL(t *testing.T) {
	result := fetchURL(BatchItem{Method: "GET", URL: "not-a-url"}, &http.Client{})
	if result.Error != "bad_url" {
		t.Errorf("expected bad_url, got %q", result.Error)
	}
}

func TestFetchURL_EmptyURL(t *testing.T) {
	result := fetchURL(BatchItem{Method: "GET", URL: ""}, &http.Client{})
	if result.Error != "bad_url" {
		t.Errorf("expected bad_url, got %q", result.Error)
	}
}

func TestFetchURL_InvalidBase64Body(t *testing.T) {
	result := fetchURL(BatchItem{
		Method: "POST",
		URL:    "https://example.com",
		Body:   "!!!not-valid-base64!!!",
	}, &http.Client{})
	if result.Error != "bad_url" {
		t.Errorf("expected bad_url for invalid base64 body, got %q", result.Error)
	}
}

func TestFetchURL_SkipsHopByHopHeaders(t *testing.T) {
	var receivedHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{
		Method: "GET",
		URL:    srv.URL,
		Headers: map[string]string{
			"X-Custom":       "keep-me",
			"Connection":     "drop-me",
			"Content-Length": "drop-me",
		},
	}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if receivedHeaders.Get("X-Custom") != "keep-me" {
		t.Error("expected X-Custom header to be forwarded")
	}
	if receivedHeaders.Get("Connection") != "" {
		t.Error("expected Connection header to be stripped")
	}
}

func TestFetchURL_NoFollowRedirect(t *testing.T) {
	redirected := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/final", http.StatusFound)
		} else {
			redirected = true
			w.WriteHeader(200)
		}
	}))
	defer srv.Close()

	f := false
	result := fetchURL(BatchItem{Method: "GET", URL: srv.URL, Follow: &f}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if result.Status != http.StatusFound {
		t.Errorf("expected 302, got %d", result.Status)
	}
	if redirected {
		t.Error("expected redirect NOT to be followed")
	}
}

func TestFetchURL_ResponseHeadersForwarded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-From-Server", "yes")
		w.WriteHeader(200)
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{Method: "GET", URL: srv.URL}, &http.Client{})

	if result.Headers["X-From-Server"] != "yes" {
		t.Errorf("expected X-From-Server header in response, got %v", result.Headers)
	}
}

func TestFetchURL_SchemeValidation(t *testing.T) {
	result := fetchURL(BatchItem{Method: "GET", URL: "ftp://example.com/file"}, &http.Client{})
	if result.Error != "bad_url" {
		t.Errorf("expected bad_url for ftp scheme, got %q", result.Error)
	}
}

func TestFetchURL_ResponseBodyBase64Encoded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte{0x00, 0x01, 0x02, 0xFF})
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{Method: "GET", URL: srv.URL}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	decoded, err := base64.StdEncoding.DecodeString(result.Body)
	if err != nil {
		t.Fatalf("body is not valid base64: %v", err)
	}
	if !strings.HasPrefix(string(decoded), "\x00\x01\x02\xFF") {
		t.Error("expected binary body preserved through base64 round-trip")
	}
}

func TestFetchURL_DefaultMethodIsGET(t *testing.T) {
	var receivedMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedMethod = r.Method
		w.WriteHeader(200)
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{Method: "", URL: srv.URL}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if receivedMethod != "GET" {
		t.Errorf("expected default method GET, got %q", receivedMethod)
	}
}

func TestFetchURL_SkipsAllHopByHopHeaders(t *testing.T) {
	var receivedHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedHeaders = r.Header.Clone()
		w.WriteHeader(200)
	}))
	defer srv.Close()

	result := fetchURL(BatchItem{
		Method: "GET",
		URL:    srv.URL,
		Headers: map[string]string{
			"X-Keep":              "yes",
			"Connection":          "drop",
			"Content-Length":      "drop",
			"Transfer-Encoding":   "drop",
			"Proxy-Connection":    "drop",
			"Proxy-Authorization": "drop",
			"Te":                  "drop",
		},
	}, &http.Client{})

	if result.Error != "" {
		t.Fatalf("unexpected error: %s", result.Error)
	}
	if receivedHeaders.Get("X-Keep") != "yes" {
		t.Error("X-Keep should be forwarded")
	}
	for _, h := range []string{"Connection", "Transfer-Encoding", "Proxy-Connection", "Proxy-Authorization", "Te"} {
		if receivedHeaders.Get(h) != "" {
			t.Errorf("hop-by-hop header %q should be stripped, got %q", h, receivedHeaders.Get(h))
		}
	}
}
