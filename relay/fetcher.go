package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	requestTimeout  = 25 * time.Second
	maxResponseSize = 10 * 1024 * 1024 // 10 MB
)

// skipRequestHeaders are hop-by-hop headers that must not be forwarded to the target.
var skipRequestHeaders = map[string]bool{
	"host":                true,
	"connection":          true,
	"content-length":      true,
	"transfer-encoding":   true,
	"proxy-connection":    true,
	"proxy-authorization": true,
	"te":                  true,
}

// fetchURL executes a single outbound HTTP request and returns a RelayResponse.
// It does NOT check SSRF — the caller (handler) is responsible for that check.
// client is injected so tests can use a plain &http.Client{} without timeout noise.
func fetchURL(item BatchItem, client *http.Client) RelayResponse {
	if item.URL == "" ||
		(!strings.HasPrefix(item.URL, "http://") && !strings.HasPrefix(item.URL, "https://")) {
		return RelayResponse{Error: "bad_url"}
	}

	var bodyReader io.Reader
	if item.Body != "" {
		decoded, err := base64.StdEncoding.DecodeString(item.Body)
		if err != nil {
			return RelayResponse{Error: "bad_url"}
		}
		bodyReader = bytes.NewReader(decoded)
	}

	method := strings.ToUpper(item.Method)
	if method == "" {
		method = "GET"
	}

	req, err := http.NewRequest(method, item.URL, bodyReader)
	if err != nil {
		return RelayResponse{Error: "bad_url"}
	}

	for k, v := range item.Headers {
		if !skipRequestHeaders[strings.ToLower(k)] {
			req.Header.Set(k, v)
		}
	}
	if item.ContentType != "" {
		req.Header.Set("Content-Type", item.ContentType)
	}

	effectiveClient := &http.Client{
		Timeout:   client.Timeout,
		Transport: client.Transport,
	}
	if effectiveClient.Timeout == 0 {
		effectiveClient.Timeout = requestTimeout
	}
	if item.Follow != nil && !*item.Follow {
		effectiveClient.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}

	resp, err := effectiveClient.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) && urlErr.Timeout() {
			return RelayResponse{Error: "timeout"}
		}
		return RelayResponse{Error: "upstream_error"}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	if err != nil {
		return RelayResponse{Error: "upstream_error"}
	}

	respHeaders := make(map[string]string)
	for k := range resp.Header {
		respHeaders[k] = resp.Header.Get(k)
	}

	return RelayResponse{
		Status:  resp.StatusCode,
		Headers: respHeaders,
		Body:    base64.StdEncoding.EncodeToString(body),
	}
}
