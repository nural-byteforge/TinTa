package main

import (
	"sync"
	"time"
)

// RateLimiter is a fixed-window counter. Safe for concurrent use.
type RateLimiter struct {
	mu      sync.Mutex
	count   int
	limit   int
	window  time.Duration
	resetAt time.Time
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	return &RateLimiter{
		limit:   limit,
		window:  window,
		resetAt: time.Now().Add(window),
	}
}

// Allow returns true if the request is within the rate limit.
func (r *RateLimiter) Allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Now().After(r.resetAt) {
		r.count = 0
		r.resetAt = time.Now().Add(r.window)
	}
	if r.count >= r.limit {
		return false
	}
	r.count++
	return true
}
