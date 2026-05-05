package main

import (
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	vpsKey := os.Getenv("VPS_KEY")
	if vpsKey == "" {
		log.Fatal("VPS_KEY environment variable is required")
	}

	lim := NewRateLimiter(500, time.Minute)

	client := &http.Client{Timeout: requestTimeout}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", healthHandler)
	mux.HandleFunc("/relay", relayHandler(vpsKey, lim, client))

	addr := ":8080"
	log.Printf("tinta-relay listening on %s", addr)
	if err := http.ListenAndServe(addr, mux); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}
