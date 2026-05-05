package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildTintaRequest_GET(t *testing.T) {
	r, _ := http.NewRequest("GET", "http://example.com/path", nil)
	r.Header.Set("User-Agent", "TestBrowser/1.0")
	r.Header.Set("Connection", "keep-alive") // hop-by-hop, must be stripped

	req, err := BuildTintaRequest("mykey", r, "http://example.com/path")
	if err != nil {
		t.Fatal(err)
	}
	if req.K != "mykey" {
		t.Errorf("K: got %q want %q", req.K, "mykey")
	}
	if req.V != 1 {
		t.Errorf("V: got %d want 1", req.V)
	}
	if req.M != "GET" {
		t.Errorf("M: got %q want GET", req.M)
	}
	if req.U != "http://example.com/path" {
		t.Errorf("U: got %q", req.U)
	}
	if req.B != "" {
		t.Errorf("B: expected empty for GET, got %q", req.B)
	}
	if !req.R {
		t.Error("R: expected true")
	}
	if req.RID == "" {
		t.Error("RID: must not be empty")
	}
	if _, ok := req.H["User-Agent"]; !ok {
		t.Error("User-Agent header should be forwarded")
	}
	if _, ok := req.H["Connection"]; ok {
		t.Error("Connection is hop-by-hop and must be stripped")
	}
}

func TestBuildTintaRequest_POST_WithBody(t *testing.T) {
	body := strings.NewReader("hello=world")
	r, _ := http.NewRequest("POST", "https://api.example.com/", body)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	req, err := BuildTintaRequest("k", r, "https://api.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if req.M != "POST" {
		t.Errorf("M: got %q want POST", req.M)
	}
	// base64("hello=world") = "aGVsbG89d29ybGQ="
	if req.B != "aGVsbG89d29ybGQ=" {
		t.Errorf("B: got %q want aGVsbG89d29ybGQ=", req.B)
	}
}

func TestMarshalUnmarshalRoundtrip(t *testing.T) {
	req := TintaRequest{K: "k", V: 1, RID: "abc", M: "GET", U: "https://x.com", H: map[string]string{}, B: "", R: true}
	data, err := MarshalTintaRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	// Ensure required fields are present
	s := string(data)
	for _, field := range []string{`"k"`, `"v"`, `"rid"`, `"m"`, `"u"`, `"r"`} {
		if !strings.Contains(s, field) {
			t.Errorf("marshalled JSON missing field %s", field)
		}
	}
}

func TestUnmarshalTintaResponse_Success(t *testing.T) {
	data := []byte(`{"s":200,"h":{"Content-Type":"text/html"},"b":"aGVsbG8="}`)
	resp, err := UnmarshalTintaResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	if resp.S != 200 {
		t.Errorf("S: got %d want 200", resp.S)
	}
	if resp.H["Content-Type"] != "text/html" {
		t.Errorf("H Content-Type: got %q", resp.H["Content-Type"])
	}
	if resp.B != "aGVsbG8=" {
		t.Errorf("B: got %q", resp.B)
	}
}

func TestUnmarshalTintaResponse_Error(t *testing.T) {
	data := []byte(`{"e":"quota_exceeded"}`)
	resp, err := UnmarshalTintaResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	if resp.E != "quota_exceeded" {
		t.Errorf("E: got %q want quota_exceeded", resp.E)
	}
}

func TestWriteTintaResponse_Success(t *testing.T) {
	resp := TintaResponse{S: 200, H: map[string]string{"X-Test": "yes"}, B: "aGVsbG8="}
	w := httptest.NewRecorder()
	if err := WriteTintaResponse(w, resp); err != nil {
		t.Fatal(err)
	}
	if w.Code != 200 {
		t.Errorf("status code: got %d want 200", w.Code)
	}
	if w.Body.String() != "hello" {
		t.Errorf("body: got %q want hello", w.Body.String())
	}
	if w.Header().Get("X-Test") != "yes" {
		t.Error("X-Test header not set")
	}
}

func TestWriteTintaResponse_SSRFError(t *testing.T) {
	resp := TintaResponse{E: "ssrf_blocked"}
	w := httptest.NewRecorder()
	WriteTintaResponse(w, resp)
	if w.Code != http.StatusForbidden {
		t.Errorf("ssrf_blocked: expected 403, got %d", w.Code)
	}
}
