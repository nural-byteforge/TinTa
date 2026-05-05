package main

import (
	"encoding/json"
	"net/http"
	"sync"
)

func healthHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// relayHandler returns an http.HandlerFunc that validates auth, checks SSRF,
// enforces the rate limit, and dispatches to fetchURL (single or batch).
func relayHandler(vpsKey string, lim *RateLimiter, client *http.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			json.NewEncoder(w).Encode(RelayResponse{Error: "bad_url"})
			return
		}

		var req RelayRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(RelayResponse{Error: "bad_url"})
			return
		}

		if req.Key != vpsKey {
			w.WriteHeader(http.StatusUnauthorized)
			json.NewEncoder(w).Encode(RelayResponse{Error: "unauthorized"})
			return
		}

		if !lim.Allow() {
			w.WriteHeader(http.StatusTooManyRequests)
			json.NewEncoder(w).Encode(RelayResponse{Error: "quota_exceeded"})
			return
		}

		// Batch mode
		if len(req.Batch) > 0 {
			results := make([]RelayResponse, len(req.Batch))
			var wg sync.WaitGroup
			for i, item := range req.Batch {
				wg.Add(1)
				go func(idx int, b BatchItem) {
					defer wg.Done()
					if isSSRFTarget(b.URL) {
						results[idx] = RelayResponse{Error: "ssrf_blocked"}
						return
					}
					results[idx] = fetchURL(b, client)
				}(i, item)
			}
			wg.Wait()
			json.NewEncoder(w).Encode(BatchResponse{Results: results})
			return
		}

		// Single mode
		if isSSRFTarget(req.URL) {
			json.NewEncoder(w).Encode(RelayResponse{Error: "ssrf_blocked"})
			return
		}
		item := BatchItem{
			Method:      req.Method,
			URL:         req.URL,
			Headers:     req.Headers,
			Body:        req.Body,
			ContentType: req.ContentType,
			Follow:      req.Follow,
		}
		json.NewEncoder(w).Encode(fetchURL(item, client))
	}
}
