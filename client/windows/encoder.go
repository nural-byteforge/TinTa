package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Proxy-Connection":    true,
	"Te":                  true,
	"Trailers":            true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

type TintaRequest struct {
	K   string            `json:"k"`
	V   int               `json:"v"`
	RID string            `json:"rid"`
	M   string            `json:"m"`
	U   string            `json:"u"`
	H   map[string]string `json:"h"`
	B   string            `json:"b"`
	R   bool              `json:"r"`
}

type TintaResponse struct {
	S int               `json:"s"`
	H map[string]string `json:"h"`
	B string            `json:"b"`
	E string            `json:"e,omitempty"`
}

func BuildTintaRequest(authKey string, r *http.Request, targetURL string) (TintaRequest, error) {
	headers := make(map[string]string)
	for k, v := range r.Header {
		if !hopByHopHeaders[k] {
			headers[k] = strings.Join(v, ", ")
		}
	}

	var bodyB64 string
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return TintaRequest{}, fmt.Errorf("read request body: %w", err)
		}
		bodyB64 = base64.StdEncoding.EncodeToString(body)
	}

	return TintaRequest{
		K:   authKey,
		V:   1,
		RID: uuid.New().String(),
		M:   r.Method,
		U:   targetURL,
		H:   headers,
		B:   bodyB64,
		R:   true,
	}, nil
}

func MarshalTintaRequest(req TintaRequest) ([]byte, error) {
	return json.Marshal(req)
}

func UnmarshalTintaResponse(data []byte) (TintaResponse, error) {
	var resp TintaResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return TintaResponse{}, fmt.Errorf("parse tinta response: %w", err)
	}
	return resp, nil
}

func WriteTintaResponse(w http.ResponseWriter, resp TintaResponse) error {
	if resp.E != "" {
		switch resp.E {
		case "ssrf_blocked":
			http.Error(w, "SSRF blocked by relay", http.StatusForbidden)
		case "unauthorized":
			http.Error(w, "Relay: unauthorized — check auth_key in config", http.StatusBadGateway)
		default:
			http.Error(w, "Relay error: "+resp.E, http.StatusBadGateway)
		}
		return nil
	}

	for k, v := range resp.H {
		w.Header().Set(k, v)
	}
	w.WriteHeader(resp.S)

	if resp.B != "" {
		body, err := base64.StdEncoding.DecodeString(resp.B)
		if err != nil {
			return fmt.Errorf("decode response body: %w", err)
		}
		_, err = w.Write(body)
		return err
	}
	return nil
}
