package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"
)

var errQuotaExceeded = errors.New("quota_exceeded")

type EndpointState int

const (
	StateHealthy EndpointState = iota
	StateUnhealthy
	StateQuotaExhausted
)

func (s EndpointState) String() string {
	switch s {
	case StateHealthy:
		return "healthy"
	case StateUnhealthy:
		return "unhealthy"
	case StateQuotaExhausted:
		return "quota_exhausted"
	default:
		return "unknown"
	}
}

type Endpoint struct {
	mu          sync.Mutex
	URL         string
	State       EndpointState
	EWMA        float64 // ms
	ConsecFails int
	RetestAt    time.Time
}

type EndpointManager struct {
	mu        sync.RWMutex
	endpoints []*Endpoint
	cfg       Config
}

func NewEndpointManager(urls []string, cfg Config) *EndpointManager {
	eps := make([]*Endpoint, len(urls))
	for i, u := range urls {
		eps[i] = &Endpoint{URL: u, State: StateHealthy}
	}
	return &EndpointManager{endpoints: eps, cfg: cfg}
}

const ewmaAlpha = 0.2

func (m *EndpointManager) recordSuccess(ep *Endpoint, latency time.Duration) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	ms := float64(latency.Milliseconds())
	if ep.EWMA == 0 {
		ep.EWMA = ms
	} else {
		ep.EWMA = ewmaAlpha*ms + (1-ewmaAlpha)*ep.EWMA
	}
	ep.ConsecFails = 0
	ep.State = StateHealthy
}

func (m *EndpointManager) recordFailure(ep *Endpoint, err error) {
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if errors.Is(err, errQuotaExceeded) {
		ep.State = StateQuotaExhausted
		ep.RetestAt = time.Now().Add(time.Hour)
		return
	}
	ep.ConsecFails++
	if ep.ConsecFails >= 3 {
		ep.State = StateUnhealthy
		ep.RetestAt = time.Now().Add(time.Duration(m.cfg.RetestIntervalS) * time.Second)
	}
}

// selectEndpoints returns (primary, hedge). Either may be nil.
// Prefers healthy endpoints sorted by EWMA. Falls back to unhealthy if none healthy.
func (m *EndpointManager) selectEndpoints() (primary *Endpoint, hedge *Endpoint) {
	m.mu.RLock()
	eps := make([]*Endpoint, len(m.endpoints))
	copy(eps, m.endpoints)
	m.mu.RUnlock()

	healthy := make([]*Endpoint, 0, len(eps))
	for _, ep := range eps {
		ep.mu.Lock()
		state := ep.State
		ep.mu.Unlock()
		if state == StateHealthy {
			healthy = append(healthy, ep)
		}
	}

	sort.Slice(healthy, func(i, j int) bool {
		healthy[i].mu.Lock()
		ewmaI := healthy[i].EWMA
		healthy[i].mu.Unlock()
		healthy[j].mu.Lock()
		ewmaJ := healthy[j].EWMA
		healthy[j].mu.Unlock()
		return ewmaI < ewmaJ
	})

	if len(healthy) >= 2 {
		return healthy[0], healthy[1]
	}
	if len(healthy) == 1 {
		return healthy[0], nil
	}

	// Fallback: any unhealthy endpoint
	for _, ep := range eps {
		ep.mu.Lock()
		state := ep.State
		ep.mu.Unlock()
		if state == StateUnhealthy {
			return ep, nil
		}
	}
	return nil, nil
}

// EndpointInfo is used by the status API.
type EndpointInfo struct {
	URL    string  `json:"url"`
	State  string  `json:"state"`
	EWMAMs float64 `json:"ewma_ms"`
}

func (m *EndpointManager) Snapshot() (connected bool, infos []EndpointInfo) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, ep := range m.endpoints {
		ep.mu.Lock()
		info := EndpointInfo{URL: ep.URL, State: ep.State.String(), EWMAMs: ep.EWMA}
		healthy := ep.State == StateHealthy
		ep.mu.Unlock()
		if healthy {
			connected = true
		}
		infos = append(infos, info)
	}
	return
}

var gasHTTPClient = &http.Client{} // timeout set per-request via context

func (m *EndpointManager) post(ctx context.Context, url string, req TintaRequest) (TintaResponse, error) {
	body, err := MarshalTintaRequest(req)
	if err != nil {
		return TintaResponse{}, fmt.Errorf("marshal request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return TintaResponse{}, fmt.Errorf("build POST: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := gasHTTPClient.Do(httpReq)
	if err != nil {
		return TintaResponse{}, fmt.Errorf("POST %s: %w", url, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return TintaResponse{}, fmt.Errorf("read response: %w", err)
	}

	tResp, err := UnmarshalTintaResponse(data)
	if err != nil {
		return TintaResponse{}, err
	}
	if tResp.E == "quota_exceeded" {
		return tResp, errQuotaExceeded
	}
	return tResp, nil
}

func (m *EndpointManager) Send(ctx context.Context, req TintaRequest) (TintaResponse, error) {
	primary, hedge := m.selectEndpoints()
	if primary == nil {
		return TintaResponse{}, fmt.Errorf("no endpoints available")
	}

	timeout := time.Duration(m.cfg.RequestTimeoutS) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type result struct {
		resp TintaResponse
		err  error
	}
	ch := make(chan result, 2)

	dispatch := func(ep *Endpoint) {
		start := time.Now()
		resp, err := m.post(ctx, ep.URL, req)
		if err == nil || errors.Is(err, errQuotaExceeded) {
			if err == nil {
				m.recordSuccess(ep, time.Since(start))
			} else {
				m.recordFailure(ep, err)
			}
			ch <- result{resp, nil}
			return
		}
		// context.Canceled means another goroutine won the race and called cancel().
		// That is not an endpoint failure — don't penalise the endpoint for it.
		if !errors.Is(err, context.Canceled) {
			m.recordFailure(ep, err)
		}
		ch <- result{err: err}
	}

	go dispatch(primary)
	pending := 1

	hedgeDelay := time.Duration(m.cfg.HedgeDelayMs) * time.Millisecond
	hedgeTimer := time.NewTimer(hedgeDelay)
	defer hedgeTimer.Stop()
	hedgeFired := false

	var firstErr error
	for pending > 0 {
		select {
		case r := <-ch:
			pending--
			if r.err == nil {
				cancel()
				return r.resp, nil
			}
			if firstErr == nil {
				firstErr = r.err
			}
		case <-hedgeTimer.C:
			if !hedgeFired && hedge != nil {
				hedgeFired = true
				go dispatch(hedge)
				pending++
			}
		case <-ctx.Done():
			return TintaResponse{}, fmt.Errorf("request timed out after %v", timeout)
		}
	}
	return TintaResponse{}, firstErr
}

func (m *EndpointManager) StartRetest(ctx context.Context) {
	interval := time.Duration(m.cfg.RetestIntervalS) * time.Second
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				m.runRetest(ctx)
			case <-ctx.Done():
				return
			}
		}
	}()
}

func (m *EndpointManager) runRetest(ctx context.Context) {
	m.mu.RLock()
	eps := make([]*Endpoint, len(m.endpoints))
	copy(eps, m.endpoints)
	m.mu.RUnlock()

	probe := TintaRequest{
		K: m.cfg.AuthKey, V: 1, RID: "probe",
		M: "GET", U: "https://www.google.com/",
		H: map[string]string{}, B: "", R: true,
	}

	for _, ep := range eps {
		ep.mu.Lock()
		shouldProbe := ep.State == StateUnhealthy && time.Now().After(ep.RetestAt)
		ep.mu.Unlock()
		if !shouldProbe {
			continue
		}

		pCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		start := time.Now()
		_, err := m.post(pCtx, ep.URL, probe)
		cancel()

		if err == nil {
			m.recordSuccess(ep, time.Since(start))
		} else {
			ep.mu.Lock()
			ep.RetestAt = time.Now().Add(time.Duration(m.cfg.RetestIntervalS) * time.Second)
			ep.mu.Unlock()
		}
	}
}
