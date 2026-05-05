package main

import (
	"testing"
	"time"
)

func TestRateLimiter_AllowsUnderLimit(t *testing.T) {
	lim := NewRateLimiter(5, time.Minute)
	for i := 0; i < 5; i++ {
		if !lim.Allow() {
			t.Fatalf("expected Allow()=true on call %d", i+1)
		}
	}
}

func TestRateLimiter_BlocksOverLimit(t *testing.T) {
	lim := NewRateLimiter(3, time.Minute)
	lim.Allow()
	lim.Allow()
	lim.Allow()
	if lim.Allow() {
		t.Fatal("expected Allow()=false after limit exhausted")
	}
}

func TestRateLimiter_ResetsAfterWindow(t *testing.T) {
	lim := NewRateLimiter(1, 50*time.Millisecond)
	lim.Allow() // exhaust
	if lim.Allow() {
		t.Fatal("expected false before window reset")
	}
	time.Sleep(60 * time.Millisecond)
	if !lim.Allow() {
		t.Fatal("expected true after window reset")
	}
}

func TestRateLimiter_ConcurrentSafe(t *testing.T) {
	lim := NewRateLimiter(1000, time.Minute)
	done := make(chan struct{})
	for i := 0; i < 100; i++ {
		go func() {
			lim.Allow()
			done <- struct{}{}
		}()
	}
	for i := 0; i < 100; i++ {
		<-done
	}
	// no race condition = test passes (run with -race to verify)
}
