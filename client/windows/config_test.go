package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig_Valid(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"auth_key":"k","endpoints":["https://e.com"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.AuthKey != "k" {
		t.Errorf("auth_key: got %q want %q", cfg.AuthKey, "k")
	}
	if cfg.HTTPPort != 8080 {
		t.Errorf("http_port default: got %d want 8080", cfg.HTTPPort)
	}
	if cfg.RequestTimeoutS != 25 {
		t.Errorf("request_timeout_s default: got %d want 25", cfg.RequestTimeoutS)
	}
}

func TestLoadConfig_DefaultsOverridable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"auth_key":"k","endpoints":["https://e.com"],"http_port":9090,"hedge_delay_ms":2000}`), 0644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.HTTPPort != 9090 {
		t.Errorf("http_port override: got %d want 9090", cfg.HTTPPort)
	}
	if cfg.HedgeDelayMs != 2000 {
		t.Errorf("hedge_delay_ms override: got %d want 2000", cfg.HedgeDelayMs)
	}
	if cfg.SOCKS5Port != 1080 {
		t.Errorf("socks5_port should stay default 1080, got %d", cfg.SOCKS5Port)
	}
}

func TestLoadConfig_MissingAuthKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"endpoints":["https://e.com"]}`), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("expected error for missing auth_key")
	}
}

func TestLoadConfig_NoEndpoints(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"auth_key":"k"}`), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadConfig(path)
	if err == nil {
		t.Fatal("expected error for empty endpoints")
	}
}

func TestLoadConfig_MissingFile(t *testing.T) {
	_, err := LoadConfig("/nonexistent/config.json")
	if err == nil {
		t.Fatal("expected error for missing file")
	}
}
